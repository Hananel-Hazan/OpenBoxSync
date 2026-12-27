use super::*;
use crate::auth::{AuthError, AuthProvider};
use crate::box_api::BoxApiConfig;
use crate::db::{NewSyncRoot, SyncMode, SyncState, TrackedItem};
use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{any, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct StaticMapAuth;

#[async_trait]
impl AuthProvider for StaticMapAuth {
    fn provider_name(&self) -> &'static str {
        "static-namemap-test"
    }

    async fn is_authenticated(&self) -> bool {
        true
    }

    async fn access_token(&self) -> Result<String, AuthError> {
        Ok("tok".to_string())
    }

    async fn force_refresh(&self) -> Result<String, AuthError> {
        Ok("tok".to_string())
    }
}

fn make_entry(id: &str, item_type: &str, name: &str) -> BoxEntry {
    BoxEntry {
        id: id.to_string(),
        item_type: item_type.to_string(),
        name: name.to_string(),
        size: Some(128),
        sha1: None,
        etag: Some("1".to_string()),
        modified_at: None,
        content_modified_at: None,
        item_status: Some("active".to_string()),
        parent: None,
        path_collection: None,
    }
}

fn make_mapped_entry(original_name: &str, item_type: ItemType) -> BackupNameMapEntry {
    BackupNameMapEntry {
        original_name: original_name.to_string(),
        item_type,
        reason: NameMapReason::classify_local_name(original_name),
        sha256_tag: sha256_name_tag(original_name),
        content_encoding: None,
        original_size: None,
        original_sha256: None,
        original_sha1: None,
    }
}

#[test]
fn test_encode_safe_box_name_edge_cases_and_bounds() {
    let empty = HashSet::new();

    // 1. Trailing, leading, and whitespace-only names.
    let stitched = encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &empty);
    let stitched_tag = sha256_name_tag("Image Series Stitched ");
    assert_eq!(
        stitched,
        format!("Image Series Stitched.obs-name-{stitched_tag}")
    );
    assert!(validate_box_item_name(&stitched).is_ok());
    assert!(validate_windows_component_name(&stitched).is_ok());

    let lead = encode_safe_box_name("  lead ", ItemType::File, &empty);
    assert_eq!(
        lead,
        format!("lead.obs-name-{}", sha256_name_tag("  lead "))
    );

    let spaces = encode_safe_box_name("   ", ItemType::File, &empty);
    assert_eq!(spaces, format!("item.obs-name-{}", sha256_name_tag("   ")));

    // Determinism check.
    assert_eq!(
        stitched,
        encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &empty)
    );

    // 2. Newlines, tabs, and control chars preserve short file extensions.
    let nl_raw = "An epilepsy mutation alters channel\nexcitability.pdf";
    let nl_mapped = encode_safe_box_name(nl_raw, ItemType::File, &empty);
    assert!(nl_mapped.ends_with(".pdf"));
    assert!(!nl_mapped.contains('\n'));
    assert!(nl_mapped.contains(&format!(".obs-name-{}", sha256_name_tag(nl_raw))));
    assert!(validate_box_item_name(&nl_mapped).is_ok());
    assert!(validate_windows_component_name(&nl_mapped).is_ok());

    for ctrl in [
        "tab\tname.txt",
        "cr\rname.log",
        "del\x7fname.bin",
        "nul\0name.dat",
    ] {
        let mapped = encode_safe_box_name(ctrl, ItemType::File, &empty);
        assert!(
            validate_box_item_name(&mapped).is_ok(),
            "failed Box rules for {ctrl:?}: {mapped}"
        );
        assert!(
            validate_windows_component_name(&mapped).is_ok(),
            "failed Windows rules for {ctrl:?}: {mapped}"
        );
    }

    // 3. Backslashes (including systemd mount unit filenames).
    let mount = encode_safe_box_name("snap-foo\\x2dbar.mount", ItemType::File, &empty);
    assert!(mount.starts_with("snap-foo_x2dbar.obs-name-"));
    assert!(mount.ends_with(".mount"));
    assert!(!mount.contains('\\'));
    assert!(validate_box_item_name(&mount).is_ok());
    assert!(validate_windows_component_name(&mount).is_ok());

    let nested_bs = encode_safe_box_name("a\\b\\c.txt", ItemType::File, &empty);
    assert!(nested_bs.starts_with("a_b_c.obs-name-"));
    assert!(nested_bs.ends_with(".txt"));

    // 4. >255-char UTF-8 names (ASCII, Hebrew, CJK, 4-byte emoji): stay <= 255 chars AND <= 255 bytes!
    let long_cases = [
        format!("{}.pdf", "a".repeat(310)),
        format!("{}.txt", "ש".repeat(200)),
        format!("{}.tar", "漢".repeat(180)),
        format!("{}.png", "🚀".repeat(120)),
        format!("{} ", "α".repeat(260)),
    ];
    for raw in &long_cases {
        let mapped = encode_safe_box_name(raw, ItemType::File, &empty);
        assert!(
            mapped.chars().count() <= BOX_MAX_FILENAME_CHARS,
            "exceeded char limit: {}",
            mapped.chars().count()
        );
        assert!(
            mapped.len() <= SAFE_MAX_FILENAME_BYTES,
            "exceeded UTF-8 byte limit: {}",
            mapped.len()
        );
        assert!(validate_box_item_name(&mapped).is_ok());
        assert!(validate_windows_component_name(&mapped).is_ok());
    }
    assert!(encode_safe_box_name(&long_cases[0], ItemType::File, &empty).ends_with(".pdf"));
    assert!(encode_safe_box_name(&long_cases[1], ItemType::File, &empty).ends_with(".txt"));
    assert!(encode_safe_box_name(&long_cases[2], ItemType::File, &empty).ends_with(".tar"));
    assert!(encode_safe_box_name(&long_cases[3], ItemType::File, &empty).ends_with(".png"));

    // 4b. Non-BMP 4-byte emoji stems and extensions + WAF gzip wrapped names.
    for emoji_raw in [
        "report_\u{1F9EA}.pdf",
        "\u{1F9EA}.\u{1F9EA}",
        "lab_\u{1F525}",
    ] {
        let mapped = encode_safe_box_name(emoji_raw, ItemType::File, &empty);
        assert!(validate_box_item_name(&mapped).is_ok());
        assert!(validate_windows_component_name(&mapped).is_ok());
        assert!(!mapped.chars().any(|c| (c as u32) > 0xFFFF));

        let waf_gz = encode_safe_waf_gzip_box_name(emoji_raw, &empty);
        assert!(waf_gz.ends_with(".gz"));
        assert!(waf_gz.contains(".obs-waf-"));
        assert!(validate_box_item_name(&waf_gz).is_ok());
        assert!(validate_windows_component_name(&waf_gz).is_ok());
    }
    let main_go_gz = encode_safe_waf_gzip_box_name("main.go", &empty);
    assert!(main_go_gz.starts_with("main.go.obs-waf-"));
    assert!(main_go_gz.ends_with(".gz"));
    let mut taken = HashSet::new();
    taken.insert(main_go_gz.to_lowercase());
    let main_go_gz_2 = encode_safe_waf_gzip_box_name("main.go", &taken);
    assert!(main_go_gz_2.ends_with("-2.gz"));
    assert_ne!(main_go_gz, main_go_gz_2);
    assert_eq!(
        wrapped_gzip_fallback_name(&main_go_gz),
        main_go_gz.strip_suffix(".gz").unwrap()
    );

    // 5. Dots, Windows reserved device names, and Windows forbidden chars.
    let special_cases = [
        ".",
        "..",
        "...",
        "CON",
        "con",
        "NUL",
        "AUX.txt",
        "COM1",
        "com9.log",
        "LPT1.tar.gz",
        "CON .txt",
        "CON.a.b",
        "a<b:c>d\"e|f?g*h.txt",
        "trailing.",
    ];
    for raw in special_cases {
        for kind in [ItemType::File, ItemType::Folder] {
            let mapped = encode_safe_box_name(raw, kind, &empty);
            assert!(
                validate_box_item_name(&mapped).is_ok(),
                "invalid Box name '{mapped}' for raw '{raw}' ({kind:?})"
            );
            assert!(
                validate_windows_component_name(&mapped).is_ok(),
                "invalid Windows name '{mapped}' for raw '{raw}' ({kind:?})"
            );
            assert!(!is_reserved_namemap_filename(&mapped));
            assert!(!is_split_backup_folder_name(&mapped));
        }
    }
    let aux_txt = encode_safe_box_name("AUX.txt", ItemType::File, &empty);
    assert!(aux_txt.starts_with("_AUX.obs-name-"));
    assert!(aux_txt.ends_with(".txt"));

    // 6. Case-collision sibling mapping and `-2`, `-3`, ... `-100` disambiguation within 255B limit.
    let mut taken = HashSet::new();
    taken.insert("svd_v11_v1".to_string());
    let first = encode_safe_box_name("svd_v11_v1", ItemType::File, &taken);
    assert_eq!(
        first,
        format!("svd_v11_v1.obs-name-{}", sha256_name_tag("svd_v11_v1"))
    );
    taken.insert(first.to_lowercase());
    let second = encode_safe_box_name("svd_v11_v1", ItemType::File, &taken);
    assert!(second.ends_with("-2"));
    taken.insert(second.to_lowercase());
    let third = encode_safe_box_name("svd_v11_v1", ItemType::File, &taken);
    assert!(third.ends_with("-3"));

    // Stress disambiguation up to -100 on an already-long multi-byte name.
    let long_raw = format!("{}.csv", "漢".repeat(150));
    let mut crowded = HashSet::new();
    for i in 1..=100usize {
        let cand = encode_safe_box_name(&long_raw, ItemType::File, &crowded);
        assert!(cand.chars().count() <= BOX_MAX_FILENAME_CHARS);
        assert!(cand.len() <= SAFE_MAX_FILENAME_BYTES);
        assert!(cand.ends_with(".csv"));
        assert!(!is_reserved_namemap_filename(&cand));
        assert!(!is_split_backup_folder_name(&cand));
        assert!(validate_box_item_name(&cand).is_ok());
        assert!(validate_windows_component_name(&cand).is_ok());
        assert!(
            crowded.insert(cand.to_lowercase()),
            "collision at iteration {i}"
        );
    }
}

#[test]
fn test_pending_namemap_parents_roundtrip_update_and_clear() {
    let store = StateStore::open_in_memory().unwrap();
    assert!(load_pending_namemap_parents(&store, 7).unwrap().is_empty());

    record_pending_namemap_parents(
        &store,
        7,
        &[
            ("p1".to_string(), "alpha".to_string()),
            ("p2".to_string(), "beta".to_string()),
        ],
    )
    .unwrap();
    let loaded = load_pending_namemap_parents(&store, 7).unwrap();
    assert_eq!(
        loaded,
        vec![
            ("p1".to_string(), "alpha".to_string()),
            ("p2".to_string(), "beta".to_string()),
        ]
    );

    // Updating an existing parent's rel_path (e.g. after folder rename) persists the new value.
    record_pending_namemap_parents(
        &store,
        7,
        &[("p1".to_string(), "alpha_renamed".to_string())],
    )
    .unwrap();
    let loaded2 = load_pending_namemap_parents(&store, 7).unwrap();
    assert_eq!(
        loaded2,
        vec![
            ("p1".to_string(), "alpha_renamed".to_string()),
            ("p2".to_string(), "beta".to_string()),
        ]
    );

    clear_pending_namemap_parents(&store, 7, &["p1".to_string()]).unwrap();
    assert_eq!(
        load_pending_namemap_parents(&store, 7).unwrap(),
        vec![("p2".to_string(), "beta".to_string())]
    );

    clear_pending_namemap_parents(&store, 7, &["p2".to_string()]).unwrap();
    assert!(load_pending_namemap_parents(&store, 7).unwrap().is_empty());
    assert!(store
        .get_meta(&pending_namemap_parents_meta_key(7))
        .unwrap()
        .is_none());
}

#[test]
fn test_decode_folder_children_case_collisions_split_composition_and_traversal() {
    let mut entries = BTreeMap::new();
    // 1. Mapped sibling colliding case-insensitively with unmapped `svd_v11_V1`.
    let svd_box = encode_safe_box_name("svd_v11_v1", ItemType::File, &HashSet::new());
    entries.insert(
        svd_box.clone(),
        make_mapped_entry("svd_v11_v1", ItemType::File),
    );
    // 2. Two mapped siblings colliding case-insensitively with EACH OTHER on Windows.
    let pair_upper_box = "pair_upper.obs-name-11111111.txt".to_string();
    let pair_lower_box = "pair_lower.obs-name-22222222.txt".to_string();
    entries.insert(
        pair_upper_box.clone(),
        make_mapped_entry("Pair_Alpha.txt", ItemType::File),
    );
    entries.insert(
        pair_lower_box.clone(),
        make_mapped_entry("pair_alpha.txt", ItemType::File),
    );
    // 3. Split + mapped file with trailing space (`big archive.tar `) -> Linux restores exact,
    //    Windows falls back cleanly to safe Box stem with a SINGLE clear warning.
    let big_mapped_base = encode_safe_box_name("big archive.tar ", ItemType::File, &HashSet::new());
    let big_split_box = crate::split_backup::split_folder_name_for(&big_mapped_base);
    entries.insert(
        big_split_box.clone(),
        make_mapped_entry("big archive.tar ", ItemType::File),
    );
    // 4. Split + mapped file (`big archive .tar`) colliding case-insensitively with unmapped
    //    `BIG ARCHIVE .TAR` on Windows.
    let big_case_base = encode_safe_box_name("big archive .tar", ItemType::File, &HashSet::new());
    let big_case_split_box = crate::split_backup::split_folder_name_for(&big_case_base);
    entries.insert(
        big_case_split_box.clone(),
        make_mapped_entry("big archive .tar", ItemType::File),
    );
    // 5. Tampered traversal-unsafe entries.
    for (idx, bad) in ["", ".", "..", "../x", "a/b", "x\0y"].iter().enumerate() {
        entries.insert(
            format!("tampered_{idx}.obs-name-deadbeef"),
            BackupNameMapEntry {
                original_name: (*bad).to_string(),
                item_type: ItemType::File,
                reason: NameMapReason::InvalidName,
                sha256_tag: "deadbeef".to_string(),
                content_encoding: None,
                original_size: None,
                original_sha256: None,
                original_sha1: None,
            },
        );
    }

    let manifest = BackupNameMapManifest::new(entries);
    // Put mapped `svd_v11_v1` BEFORE unmapped `svd_v11_V1` to prove unmapped always wins on CI FS!
    let mut raw = vec![
        make_entry("f-svd-mapped", "file", &svd_box),
        make_entry("f-svd-clean", "file", "svd_v11_V1"),
        make_entry("f-pair-1", "file", &pair_upper_box),
        make_entry("f-pair-2", "file", &pair_lower_box),
        make_entry("d-big-split", "folder", &big_split_box),
        make_entry("f-big-clean", "file", "BIG ARCHIVE .TAR"),
        make_entry("d-big-case-split", "folder", &big_case_split_box),
    ];
    for idx in 0..6 {
        raw.push(make_entry(
            &format!("f-bad-{idx}"),
            "file",
            &format!("tampered_{idx}.obs-name-deadbeef"),
        ));
    }

    // Linux (case-sensitive, POSIX rules): all legitimate names restore verbatim!
    let (linux_children, linux_warns) =
        decode_folder_children_with_manifest(raw.clone(), &manifest, false, false);
    assert_eq!(
        linux_warns.len(),
        6,
        "expected 6 tampered traversal warnings"
    );
    let by_id = |list: &[DecodedFolderChild], id: &str| {
        list.iter().find(|c| c.box_entry.id == id).unwrap().clone()
    };
    assert_eq!(
        by_id(&linux_children, "f-svd-mapped").logical_name,
        "svd_v11_v1"
    );
    assert!(by_id(&linux_children, "f-svd-mapped")
        .fallback_warning
        .is_none());
    assert_eq!(
        by_id(&linux_children, "f-svd-clean").logical_name,
        "svd_v11_V1"
    );
    assert_eq!(
        by_id(&linux_children, "f-pair-1").logical_name,
        "Pair_Alpha.txt"
    );
    assert_eq!(
        by_id(&linux_children, "f-pair-2").logical_name,
        "pair_alpha.txt"
    );
    assert_eq!(
        by_id(&linux_children, "d-big-split").logical_name,
        "big archive.tar "
    );
    assert!(by_id(&linux_children, "d-big-split")
        .fallback_warning
        .is_none());
    assert_eq!(
        by_id(&linux_children, "d-big-case-split").logical_name,
        "big archive .tar"
    );
    assert!(by_id(&linux_children, "d-big-case-split")
        .fallback_warning
        .is_none());
    for (idx, bad) in ["", ".", "..", "../x", "a/b", "x\0y"].iter().enumerate() {
        let c = by_id(&linux_children, &format!("f-bad-{idx}"));
        assert_eq!(c.logical_name, *bad);
        assert!(is_traversal_unsafe_name(&c.logical_name));
    }

    // Windows (`case_insensitive_fs = true, windows_rules = true`):
    // - Unmapped `svd_v11_V1` wins; mapped `svd_v11_v1` falls back to `svd_box` with warning.
    // - `Pair_Alpha.txt` wins; `pair_alpha.txt` falls back to `pair_lower_box` with warning.
    // - Trailing-space split `big archive.tar ` falls back to `big_split_box` with 1 warning mentioning `big_mapped_base`.
    // - Case-colliding split `big archive .tar` falls back to `big_case_split_box` with 1 warning mentioning `big_case_base`.
    let (win_children, win_warns) =
        decode_folder_children_with_manifest(raw, &manifest, true, true);
    assert_eq!(win_warns.len(), 6);
    let svd_m = by_id(&win_children, "f-svd-mapped");
    assert_eq!(svd_m.logical_name, svd_box);
    assert!(svd_m
        .fallback_warning
        .as_deref()
        .unwrap()
        .contains("conflicts case-insensitively"));
    assert_eq!(
        by_id(&win_children, "f-svd-clean").logical_name,
        "svd_v11_V1"
    );

    assert_eq!(
        by_id(&win_children, "f-pair-1").logical_name,
        "Pair_Alpha.txt"
    );
    assert!(by_id(&win_children, "f-pair-1").fallback_warning.is_none());
    let pair_2 = by_id(&win_children, "f-pair-2");
    assert_eq!(pair_2.logical_name, pair_lower_box);
    assert!(pair_2.fallback_warning.is_some());

    let big_sp = by_id(&win_children, "d-big-split");
    assert_eq!(big_sp.logical_name, big_split_box);
    assert!(big_sp
        .fallback_warning
        .as_deref()
        .unwrap()
        .contains(&big_mapped_base));

    let big_case_sp = by_id(&win_children, "d-big-case-split");
    assert_eq!(big_case_sp.logical_name, big_case_split_box);
    assert!(big_case_sp
        .fallback_warning
        .as_deref()
        .unwrap()
        .contains(&big_case_base));
}

#[tokio::test]
async fn test_download_and_parse_box_namemap_caps_and_cancel() {
    let server = MockServer::start().await;
    let cfg = BoxApiConfig {
        api_base_url: server.uri(),
        upload_base_url: server.uri(),
        max_retries: 0,
        base_retry_delay: Duration::from_millis(1),
        request_timeout: Duration::from_secs(5),
    };
    let client = BoxApiClient::new(Arc::new(StaticMapAuth), cfg).unwrap();

    // 1. Pre-cancelled returns Cancelled with 0 HTTP calls.
    let cancel = CancelSignal::new();
    cancel.cancel();
    let entry = make_entry("nm-1", "file", BACKUP_NAMEMAP_FILENAME);
    let err = download_and_parse_box_namemap(&client, &entry, Some(&cancel))
        .await
        .unwrap_err();
    assert!(matches!(err, SafeNameMapError::Cancelled));

    // 2. Entry advertising size > MAX_BACKUP_NAMEMAP_BYTES fails immediately with 0 HTTP calls.
    let mut huge_entry = make_entry("nm-huge", "file", BACKUP_NAMEMAP_FILENAME);
    huge_entry.size = Some((MAX_BACKUP_NAMEMAP_BYTES + 1) as u64);
    let err = download_and_parse_box_namemap(&client, &huge_entry, None)
        .await
        .unwrap_err();
    assert!(matches!(err, SafeNameMapError::InvalidManifest(_)));

    // 3. Stream exceeding MAX_BACKUP_NAMEMAP_BYTES (even when `entry.size` is None) is aborted cleanly.
    let mut unknown_sz_entry = make_entry("nm-stream-big", "file", BACKUP_NAMEMAP_FILENAME);
    unknown_sz_entry.size = None;
    let oversized_body = vec![b' '; MAX_BACKUP_NAMEMAP_BYTES + 128];
    Mock::given(method("GET"))
        .and(path("/2.0/files/nm-stream-big/content"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized_body))
        .mount(&server)
        .await;
    let err = download_and_parse_box_namemap(&client, &unknown_sz_entry, None)
        .await
        .unwrap_err();
    assert!(matches!(err, SafeNameMapError::InvalidManifest(_)));

    // 4. Unsupported schema version fails with InvalidManifest.
    Mock::given(method("GET"))
        .and(path("/2.0/files/nm-v2/content"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": 99,
            "app_version": "9.9.9",
            "updated_at": "2026-01-01T00:00:00Z",
            "entries": {}
        })))
        .mount(&server)
        .await;
    let v2_entry = make_entry("nm-v2", "file", BACKUP_NAMEMAP_FILENAME);
    let err = download_and_parse_box_namemap(&client, &v2_entry, None)
        .await
        .unwrap_err();
    assert!(matches!(err, SafeNameMapError::InvalidManifest(_)));
}

struct MockSidecarState {
    sidecar: Option<(String, String, u32, Vec<u8>)>, // (id, item_type, etag, bytes)
    extra_items: Vec<(String, String, String)>,      // (id, item_type, name)
    fail_first_version_412: bool,
    inject_race_409_on_new: Option<(String, Vec<u8>)>,
    uploads_new: usize,
    uploads_ver: usize,
    deletes: usize,
}

struct SidecarResponder {
    state: Arc<Mutex<MockSidecarState>>,
    folder_id: String,
}

fn extract_multipart_file_bytes(req: &Request) -> Vec<u8> {
    let ct = req
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .expect("content-type");
    let boundary = ct
        .split("boundary=")
        .nth(1)
        .expect("boundary")
        .trim()
        .trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let body = req.body.as_slice();
    let mut positions = Vec::new();
    let mut i = 0usize;
    while i + delim.len() <= body.len() {
        if &body[i..i + delim.len()] == delim.as_slice() {
            positions.push(i);
            i += delim.len();
        } else {
            i += 1;
        }
    }
    for w in positions.windows(2) {
        let part = &body[w[0] + delim.len()..w[1]];
        let part = part.strip_prefix(b"\r\n").unwrap_or(part);
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let Some(hdr_end) = part.windows(4).position(|x| x == b"\r\n\r\n") else {
            continue;
        };
        let hdrs = String::from_utf8_lossy(&part[..hdr_end]);
        if hdrs.contains("name=\"file\"") {
            return part[hdr_end + 4..].to_vec();
        }
    }
    panic!("missing file part in multipart upload");
}

impl Respond for SidecarResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let m = req.method.as_str();
        let p = req.url.path();
        let mut st = self.state.lock().unwrap();

        if m == "GET" && p == format!("/2.0/folders/{}/items", self.folder_id) {
            let mut entries = Vec::new();
            if let Some((ref id, ref item_type, etag, ref bytes)) = st.sidecar {
                entries.push(serde_json::json!({
                    "type": item_type,
                    "id": id,
                    "name": BACKUP_NAMEMAP_FILENAME,
                    "size": bytes.len(),
                    "etag": etag.to_string(),
                    "item_status": "active"
                }));
            }
            for (id, item_type, name) in &st.extra_items {
                entries.push(serde_json::json!({
                    "type": item_type,
                    "id": id,
                    "name": name,
                    "size": 16,
                    "etag": "1",
                    "item_status": "active"
                }));
            }
            return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": entries.len(),
                "entries": entries
            }));
        }

        if m == "GET" && p.starts_with("/2.0/files/") && p.ends_with("/content") {
            let fid = p
                .trim_start_matches("/2.0/files/")
                .trim_end_matches("/content");
            if let Some((ref id, _, _, ref bytes)) = st.sidecar {
                if id == fid {
                    return ResponseTemplate::new(200).set_body_bytes(bytes.clone());
                }
            }
            return ResponseTemplate::new(404);
        }

        if m == "POST" && p == "/api/2.0/files/content" {
            st.uploads_new += 1;
            if let Some((race_id, race_bytes)) = st.inject_race_409_on_new.take() {
                st.sidecar = Some((race_id.clone(), "file".to_string(), 1, race_bytes));
                return ResponseTemplate::new(409).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 409,
                    "code": "item_name_in_use",
                    "message": "Item already exists",
                    "context_info": {
                        "conflicts": [{
                            "type": "file",
                            "id": race_id,
                            "name": BACKUP_NAMEMAP_FILENAME
                        }]
                    }
                }));
            }
            let bytes = extract_multipart_file_bytes(req);
            let id = "sc-1".to_string();
            st.sidecar = Some((id.clone(), "file".to_string(), 1, bytes.clone()));
            return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "entries": [{
                    "type": "file",
                    "id": id,
                    "name": BACKUP_NAMEMAP_FILENAME,
                    "size": bytes.len(),
                    "etag": "1",
                    "item_status": "active"
                }]
            }));
        }

        if m == "POST" && p.starts_with("/api/2.0/files/") && p.ends_with("/content") {
            st.uploads_ver += 1;
            let has_if_match = req.headers.get("if-match").is_some();
            if st.fail_first_version_412 && has_if_match {
                st.fail_first_version_412 = false;
                return ResponseTemplate::new(412).set_body_json(serde_json::json!({
                    "type": "error",
                    "status": 412,
                    "code": "precondition_failed",
                    "message": "ETag mismatch"
                }));
            }
            let bytes = extract_multipart_file_bytes(req);
            if let Some((ref id, _, ref mut etag, ref mut cur_bytes)) = st.sidecar {
                *etag += 1;
                *cur_bytes = bytes;
                return ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "entries": [{
                        "type": "file",
                        "id": id.clone(),
                        "name": BACKUP_NAMEMAP_FILENAME,
                        "size": cur_bytes.len(),
                        "etag": etag.to_string(),
                        "item_status": "active"
                    }]
                }));
            }
            return ResponseTemplate::new(404);
        }

        if m == "DELETE" && p.starts_with("/2.0/files/") {
            st.deletes += 1;
            st.sidecar = None;
            return ResponseTemplate::new(204);
        }

        ResponseTemplate::new(404)
    }
}

#[tokio::test]
async fn test_sync_box_folder_namemap_lifecycle_collisions_412_and_409_race() {
    let server = MockServer::start().await;
    let state = Arc::new(Mutex::new(MockSidecarState {
        sidecar: None,
        extra_items: Vec::new(),
        fail_first_version_412: false,
        inject_race_409_on_new: None,
        uploads_new: 0,
        uploads_ver: 0,
        deletes: 0,
    }));
    Mock::given(any())
        .respond_with(SidecarResponder {
            state: Arc::clone(&state),
            folder_id: "fld-1".to_string(),
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticMapAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    let tmp = TempDir::new().unwrap();
    let box_name_1 =
        encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &HashSet::new());
    let mut expected_1 = BTreeMap::new();
    expected_1.insert(
        box_name_1.clone(),
        make_mapped_entry("Image Series Stitched ", ItemType::Folder),
    );

    // 1. Local sibling `.openboxsync-namemap.json` (any case) refuses with 0 Box calls!
    let local_clash_dir = tmp.path().join("clash");
    std::fs::create_dir_all(&local_clash_dir).unwrap();
    std::fs::write(local_clash_dir.join(".OPENBOXSYNC-NAMEMAP.JSON"), b"user").unwrap();
    let err = sync_box_folder_namemap(
        &client,
        "fld-1",
        Some(&local_clash_dir),
        "clash",
        &expected_1,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        SafeNameMapError::LocalSidecarCollision { .. }
    ));
    assert_eq!(state.lock().unwrap().uploads_new, 0);

    // 2. Upload new sidecar when absent.
    let clean_dir = tmp.path().join("clean");
    std::fs::create_dir_all(&clean_dir).unwrap();
    let out = sync_box_folder_namemap(
        &client,
        "fld-1",
        Some(&clean_dir),
        "clean",
        &expected_1,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        out,
        SidecarSyncOutcome::Uploaded {
            box_file_id: "sc-1".to_string(),
            entries: 1
        }
    );
    assert_eq!(state.lock().unwrap().uploads_new, 1);

    // 3. Re-sync with identical entries returns Unchanged with 0 upload calls!
    let out2 = sync_box_folder_namemap(
        &client,
        "fld-1",
        Some(&clean_dir),
        "clean",
        &expected_1,
        None,
    )
    .await
    .unwrap();
    assert_eq!(out2, SidecarSyncOutcome::Unchanged);
    assert_eq!(state.lock().unwrap().uploads_new, 1);
    assert_eq!(state.lock().unwrap().uploads_ver, 0);

    // 4. Changed entries updates atomically via upload_file_version, recovering from 412 If-Match mismatch!
    let box_name_2 = encode_safe_box_name("svd_v11_v1", ItemType::File, &HashSet::new());
    let mut expected_2 = expected_1.clone();
    expected_2.insert(box_name_2, make_mapped_entry("svd_v11_v1", ItemType::File));
    state.lock().unwrap().fail_first_version_412 = true;
    let out3 = sync_box_folder_namemap(
        &client,
        "fld-1",
        Some(&clean_dir),
        "clean",
        &expected_2,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        out3,
        SidecarSyncOutcome::Uploaded {
            box_file_id: "sc-1".to_string(),
            entries: 2
        }
    );
    assert_eq!(
        state.lock().unwrap().uploads_ver,
        2,
        "1 initial 412 + 1 fallback retry"
    );

    // 5. Empty expected_entries automatically trashes valid OpenBoxSync sidecar.
    let empty = BTreeMap::new();
    let out4 = sync_box_folder_namemap(&client, "fld-1", Some(&clean_dir), "clean", &empty, None)
        .await
        .unwrap();
    assert_eq!(out4, SidecarSyncOutcome::TrashedEmpty);
    assert_eq!(state.lock().unwrap().deletes, 1);

    // 6. Existing Box `.openboxsync-namemap.json` that is NOT valid namemap JSON ->
    //    RemoteNonSidecarCollision on BOTH overwrite AND trash (0 writes, 0 deletes)!
    {
        let mut st = state.lock().unwrap();
        st.sidecar = Some((
            "user-file-9".to_string(),
            "file".to_string(),
            1,
            br#"{"not":"an openboxsync namemap"}"#.to_vec(),
        ));
        st.uploads_ver = 0;
        st.deletes = 0;
    }
    let err_ow = sync_box_folder_namemap(
        &client,
        "fld-1",
        Some(&clean_dir),
        "clean",
        &expected_1,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_ow,
        SafeNameMapError::RemoteNonSidecarCollision { .. }
    ));
    let err_trash =
        sync_box_folder_namemap(&client, "fld-1", Some(&clean_dir), "clean", &empty, None)
            .await
            .unwrap_err();
    assert!(matches!(
        err_trash,
        SafeNameMapError::RemoteNonSidecarCollision { .. }
    ));
    assert_eq!(state.lock().unwrap().uploads_ver, 0);
    assert_eq!(state.lock().unwrap().deletes, 0);

    // 7. Concurrent 409 Conflict race on upload_new_file:
    //    - If the racing file IS a valid OpenBoxSync namemap, updates it via upload_file_version cleanly!
    let older_manifest_bytes =
        serde_json::to_vec(&BackupNameMapManifest::new(expected_1.clone())).unwrap();
    {
        let mut st = state.lock().unwrap();
        st.sidecar = None;
        st.inject_race_409_on_new = Some(("sc-race".to_string(), older_manifest_bytes));
        st.uploads_ver = 0;
    }
    let out_race = sync_box_folder_namemap(
        &client,
        "fld-1",
        Some(&clean_dir),
        "clean",
        &expected_2,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        out_race,
        SidecarSyncOutcome::Uploaded {
            box_file_id: "sc-race".to_string(),
            entries: 2
        }
    );
    assert_eq!(state.lock().unwrap().uploads_ver, 1);

    //    - If the racing file is NOT a valid OpenBoxSync namemap, refuses with RemoteNonSidecarCollision!
    {
        let mut st = state.lock().unwrap();
        st.sidecar = None;
        st.inject_race_409_on_new = Some(("user-race".to_string(), b"plain user notes".to_vec()));
        st.uploads_ver = 0;
    }
    let err_race = sync_box_folder_namemap(
        &client,
        "fld-1",
        Some(&clean_dir),
        "clean",
        &expected_2,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_race,
        SafeNameMapError::RemoteNonSidecarCollision { .. }
    ));
    assert_eq!(state.lock().unwrap().uploads_ver, 0);
}

#[test]
fn test_build_expected_namemap_entries_composes_regular_and_split_items() {
    let store = StateStore::open_in_memory().unwrap();
    let root = store
        .insert_sync_root(&NewSyncRoot {
            box_folder_id: "root-0".to_string(),
            name: "Backup".to_string(),
            sync_mode: SyncMode::BackupUploadOnly,
            local_path: "/backup".to_string(),
            local_override_path: None,
            root_marker_uuid: "uuid-nm-1".to_string(),
            expected_mount_point: None,
            expected_device_id: None,
            enabled: true,
        })
        .unwrap();

    let mapped_folder =
        encode_safe_box_name("Image Series Stitched ", ItemType::Folder, &HashSet::new());
    let mapped_split_base =
        encode_safe_box_name("big archive.tar ", ItemType::File, &HashSet::new());
    let mapped_split_folder = crate::split_backup::split_folder_name_for(&mapped_split_base);

    let now = "2026-06-15T00:00:00Z".to_string();
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "box-dir-1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("root-0".to_string()),
            item_type: ItemType::Folder,
            rel_path: "Image Series Stitched ".to_string(),
            name: "Image Series Stitched ".to_string(),
            size: 0,
            sha1: None,
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: Some(mapped_folder.clone()),
        })
        .unwrap();
    store
        .upsert_tracked_item(&TrackedItem {
            box_id: "box-split-1".to_string(),
            sync_root_id: root.id,
            parent_box_id: Some("root-0".to_string()),
            item_type: ItemType::File,
            rel_path: "big archive.tar ".to_string(),
            name: "big archive.tar ".to_string(),
            size: 4096,
            sha1: Some("a".repeat(40)),
            etag: Some("1".to_string()),
            remote_modified_at: None,
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            sync_state: SyncState::Synced,
            last_synced_at: Some(now.clone()),
            updated_at: now.clone(),
            remote_name: Some(mapped_split_base),
        })
        .unwrap();
    store
        .upsert_split_backup(&crate::db::UpsertSplitBackup {
            sync_root_id: root.id,
            rel_path: "big archive.tar ".to_string(),
            parent_box_id: "root-0".to_string(),
            split_folder_box_id: "box-split-1".to_string(),
            split_folder_name: mapped_split_folder.clone(),
            manifest_box_id: Some("m-1".to_string()),
            readme_box_id: Some("r-1".to_string()),
            total_size: 4096,
            part_size: 2048,
            whole_file_sha256: Some("b".repeat(64)),
            whole_file_sha1: Some("a".repeat(40)),
            local_mtime_ns: None,
            local_dev: None,
            local_ino: None,
            state: crate::db::SplitBackupState::Committed,
            parts: Vec::new(),
        })
        .unwrap();

    let entries = build_expected_namemap_entries(&store, root.id, "root-0").unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.get(&mapped_folder).unwrap().original_name,
        "Image Series Stitched "
    );
    assert_eq!(
        entries.get(&mapped_split_folder).unwrap().original_name,
        "big archive.tar "
    );
    assert_eq!(
        entries.get(&mapped_split_folder).unwrap().item_type,
        ItemType::File
    );
    let manifest = BackupNameMapManifest::new(entries);
    assert!(manifest.validate_strict().is_ok());
}

#[tokio::test]
async fn test_audit_regressions_collision_protection_and_keep_on_box_merge() {
    // 1. Linux exact-name collision protection:
    //    - Unmapped `"docs"` and `"report.txt"` must ALWAYS beat mapped entries claiming the
    //      same exact name (even if the mapped Box item sorts earlier by `box_id`).
    //    - Two mapped siblings claiming `"same.txt"` must not collide; the second falls back.
    //    - Mapped-to-fallback theft (`a_steal` claiming `b_bs.obs-name-22222222` while `b_bs`
    //      falls back because of `\`) must be blocked via `reserved_fallback_counts`.
    let mut entries = BTreeMap::new();
    entries.insert(
        "evil_dir.obs-name-11111111".to_string(),
        make_mapped_entry("docs", ItemType::Folder),
    );
    entries.insert(
        "evil_file.obs-name-22222222".to_string(),
        make_mapped_entry("report.txt", ItemType::File),
    );
    entries.insert(
        "dup_1.obs-name-33333333".to_string(),
        make_mapped_entry("same.txt", ItemType::File),
    );
    entries.insert(
        "dup_2.obs-name-44444444".to_string(),
        make_mapped_entry("same.txt", ItemType::File),
    );
    entries.insert(
        "a_steal.obs-name-55555555".to_string(),
        make_mapped_entry("b_bs.obs-name-66666666", ItemType::File),
    );
    entries.insert(
        "b_bs.obs-name-66666666".to_string(),
        make_mapped_entry("bad\\name", ItemType::File),
    );
    let manifest = BackupNameMapManifest::new(entries);

    let raw = vec![
        make_entry("a-evil-dir", "folder", "evil_dir.obs-name-11111111"),
        make_entry("z-real-docs", "folder", "docs"),
        make_entry("a-evil-file", "file", "evil_file.obs-name-22222222"),
        make_entry("z-real-report", "file", "report.txt"),
        make_entry("f-dup-1", "file", "dup_1.obs-name-33333333"),
        make_entry("f-dup-2", "file", "dup_2.obs-name-44444444"),
        make_entry("f-steal", "file", "a_steal.obs-name-55555555"),
        make_entry("f-bs", "file", "b_bs.obs-name-66666666"),
    ];
    let (linux_children, linux_warns) =
        decode_folder_children_with_manifest(raw, &manifest, false, false);
    assert!(linux_warns.is_empty());
    let by_id = |list: &[DecodedFolderChild], id: &str| {
        list.iter().find(|c| c.box_entry.id == id).unwrap().clone()
    };
    assert_eq!(by_id(&linux_children, "z-real-docs").logical_name, "docs");
    assert_eq!(
        by_id(&linux_children, "a-evil-dir").logical_name,
        "evil_dir.obs-name-11111111"
    );
    assert!(by_id(&linux_children, "a-evil-dir")
        .fallback_warning
        .is_some());
    assert_eq!(
        by_id(&linux_children, "z-real-report").logical_name,
        "report.txt"
    );
    assert_eq!(
        by_id(&linux_children, "a-evil-file").logical_name,
        "evil_file.obs-name-22222222"
    );
    assert!(by_id(&linux_children, "a-evil-file")
        .fallback_warning
        .is_some());
    assert_eq!(by_id(&linux_children, "f-dup-1").logical_name, "same.txt");
    assert_eq!(
        by_id(&linux_children, "f-dup-2").logical_name,
        "dup_2.obs-name-44444444"
    );
    assert!(by_id(&linux_children, "f-dup-2").fallback_warning.is_some());
    assert_eq!(
        by_id(&linux_children, "f-steal").logical_name,
        "a_steal.obs-name-55555555"
    );
    assert!(by_id(&linux_children, "f-steal").fallback_warning.is_some());
    assert_eq!(
        by_id(&linux_children, "f-bs").logical_name,
        "b_bs.obs-name-66666666"
    );
    assert!(by_id(&linux_children, "f-bs").fallback_warning.is_some());

    // 2. Unicode case folding on Windows (`Äpfel.txt` vs `äpfel.txt`): must collide case-insensitively!
    let mut uni_entries = BTreeMap::new();
    uni_entries.insert(
        "aepfel.obs-name-77777777.txt".to_string(),
        make_mapped_entry("äpfel.txt", ItemType::File),
    );
    let uni_manifest = BackupNameMapManifest::new(uni_entries);
    let uni_raw = vec![
        make_entry("u-mapped", "file", "aepfel.obs-name-77777777.txt"),
        make_entry("u-clean", "file", "Äpfel.txt"),
    ];
    let (win_uni, _) = decode_folder_children_with_manifest(uni_raw, &uni_manifest, true, true);
    assert_eq!(by_id(&win_uni, "u-clean").logical_name, "Äpfel.txt");
    assert_eq!(
        by_id(&win_uni, "u-mapped").logical_name,
        "aepfel.obs-name-77777777.txt"
    );
    assert!(by_id(&win_uni, "u-mapped").fallback_warning.is_some());

    // 3. Active-Box merge preservation: `sync_box_folder_namemap` must preserve existing
    //    manifest entries whose Box items are STILL active on Box (e.g. `KeepOnBox` / `.boxignore`),
    //    while pruning entries whose Box items are gone, and only trashing the sidecar once no
    //    mapped Box items remain active in the folder!
    let server = MockServer::start().await;
    let archived_box = encode_safe_box_name("archived .txt", ItemType::File, &HashSet::new());
    let deleted_box = encode_safe_box_name("deleted .txt", ItemType::File, &HashSet::new());
    let live_box = encode_safe_box_name("live .txt", ItemType::File, &HashSet::new());

    let mut initial_entries = BTreeMap::new();
    initial_entries.insert(
        archived_box.clone(),
        make_mapped_entry("archived .txt", ItemType::File),
    );
    initial_entries.insert(
        deleted_box.clone(),
        make_mapped_entry("deleted .txt", ItemType::File),
    );
    let initial_bytes = serde_json::to_vec(&BackupNameMapManifest::new(initial_entries)).unwrap();

    let state = Arc::new(Mutex::new(MockSidecarState {
        sidecar: Some(("sc-keep".to_string(), "file".to_string(), 1, initial_bytes)),
        extra_items: vec![
            (
                "box-arch".to_string(),
                "file".to_string(),
                archived_box.clone(),
            ),
            ("box-live".to_string(), "file".to_string(), live_box.clone()),
        ],
        fail_first_version_412: false,
        inject_race_409_on_new: None,
        uploads_new: 0,
        uploads_ver: 0,
        deletes: 0,
    }));
    Mock::given(any())
        .respond_with(SidecarResponder {
            state: Arc::clone(&state),
            folder_id: "fld-keep".to_string(),
        })
        .mount(&server)
        .await;

    let client = BoxApiClient::new(
        Arc::new(StaticMapAuth),
        BoxApiConfig {
            api_base_url: server.uri(),
            upload_base_url: server.uri(),
            max_retries: 0,
            base_retry_delay: Duration::from_millis(1),
            request_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();

    let mut expected_live_only = BTreeMap::new();
    expected_live_only.insert(
        live_box.clone(),
        make_mapped_entry("live .txt", ItemType::File),
    );
    let out = sync_box_folder_namemap(&client, "fld-keep", None, "", &expected_live_only, None)
        .await
        .unwrap();
    assert_eq!(
        out,
        SidecarSyncOutcome::Uploaded {
            box_file_id: "sc-keep".to_string(),
            entries: 2,
        }
    );
    {
        let st = state.lock().unwrap();
        let raw_bytes = &st.sidecar.as_ref().unwrap().3;
        let parsed: BackupNameMapManifest = serde_json::from_slice(raw_bytes).unwrap();
        assert!(parsed.entries.contains_key(&live_box));
        assert!(
            parsed.entries.contains_key(&archived_box),
            "active archived Box item must be preserved in sidecar"
        );
        assert!(
            !parsed.entries.contains_key(&deleted_box),
            "deleted Box item must be pruned from sidecar"
        );
    }

    // Empty `expected` while `archived_box` is still active on Box (and `live_box` is removed):
    // must update sidecar down to 1 entry (`archived_box`) and NOT trash it!
    state
        .lock()
        .unwrap()
        .extra_items
        .retain(|(_, _, n)| n != &live_box);
    let empty = BTreeMap::new();
    let out_keep = sync_box_folder_namemap(&client, "fld-keep", None, "", &empty, None)
        .await
        .unwrap();
    assert_eq!(
        out_keep,
        SidecarSyncOutcome::Uploaded {
            box_file_id: "sc-keep".to_string(),
            entries: 1,
        }
    );
    assert_eq!(state.lock().unwrap().deletes, 0);

    // Once `archived_box` is gone from Box too, empty `expected` auto-trashes the sidecar.
    state.lock().unwrap().extra_items.clear();
    let out_trash = sync_box_folder_namemap(&client, "fld-keep", None, "", &empty, None)
        .await
        .unwrap();
    assert_eq!(out_trash, SidecarSyncOutcome::TrashedEmpty);
    assert_eq!(state.lock().unwrap().deletes, 1);
}
