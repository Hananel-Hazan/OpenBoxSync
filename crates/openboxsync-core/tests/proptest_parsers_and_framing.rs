use openboxsync_core::box_api::{validate_box_item_name, BoxEntry};
use openboxsync_core::db::ItemType;
use openboxsync_core::ignore::{
    extract_concrete_pattern_prefix, normalize_rel_path, normalize_rel_path_cow,
    validate_user_ignore_pattern, IgnoreFilter, IgnoreRuleLayer,
};
use openboxsync_core::ipc::{read_line_capped, IpcError, IpcPayload, IpcRequest, IpcResponse};
use openboxsync_core::platform::validate_windows_component_name;
use openboxsync_core::restore::{is_safe_restore_component, resolve_safe_restore_filename};
use openboxsync_core::safe_namemap::{
    decode_folder_children_with_manifest, encode_safe_box_name, encode_safe_waf_gzip_box_name,
    is_reserved_namemap_filename, is_traversal_unsafe_name, sha256_name_tag, BackupNameMapEntry,
    BackupNameMapManifest, NameMapReason, SafeNameMapError, BACKUP_NAMEMAP_SCHEMA_VERSION,
    MAX_BACKUP_NAMEMAP_BYTES,
};
use openboxsync_core::split_backup::{
    is_split_backup_folder_name, split_folder_name_for, split_part_filename,
    validate_manifest_original_name, SplitBackupError, SplitBackupManifest, SplitBackupPartEntry,
    SPLIT_BACKUP_FOLDER_SUFFIX, SPLIT_BACKUP_SCHEMA_VERSION,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, BufReader, ReadBuf};

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Async reader that delivers an underlying byte slice in configurable small chunks to stress
/// partial buffer fills, multi-iteration accumulation, and boundary cap checks in `read_line_capped`.
struct ChunkedSliceReader {
    data: Vec<u8>,
    pos: usize,
    chunk_size: usize,
}

impl ChunkedSliceReader {
    fn new(data: Vec<u8>, chunk_size: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk_size: chunk_size.max(1),
        }
    }
}

impl AsyncRead for ChunkedSliceReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let remaining = self.data.len() - self.pos;
        let to_copy = remaining.min(self.chunk_size).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + to_copy]);
        self.pos += to_copy;
        Poll::Ready(Ok(()))
    }
}

/// Lazy streaming reader emitting `total_bytes` of a repeating byte without allocating the stream
/// upfront, so >4 MiB cap tests prove bounded memory usage without OOM.
struct RepeatingStreamReader {
    remaining: usize,
    byte: u8,
    bytes_read: Arc<AtomicUsize>,
}

impl AsyncRead for RepeatingStreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.remaining == 0 {
            return Poll::Ready(Ok(()));
        }
        let take = self.remaining.min(buf.remaining()).min(8192);
        let slice = buf.initialize_unfilled_to(take);
        slice.fill(self.byte);
        buf.advance(take);
        self.remaining -= take;
        self.bytes_read.fetch_add(take, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Strategies
// ---------------------------------------------------------------------------

fn adversarial_boxignore_line() -> impl Strategy<Value = String> {
    prop_oneof![
        // Arbitrary UTF-8 strings
        ".{0,64}",
        // Comments and negations with trailing spaces, slashes, brackets, escapes
        "(#|!|!!|/){0,2}[a-zA-Z0-9_.*?!\\[\\]\\{\\}\\\\ /\\-\\t]{0,40}(   |/|\\\\)?",
        // Malformed glob constructs
        prop_oneof![
            Just("[unclosed".to_string()),
            Just("a[z-a]b".to_string()),
            Just("{unclosed,glob".to_string()),
            Just("trailing\\".to_string()),
            Just("   # indented comment   ".to_string()),
            Just("!/leading/negation/".to_string()),
            Just("**/deep/**/match/**".to_string()),
            Just("file with spaces   ".to_string()),
            Just("!*.tmp".to_string()),
            Just("*.tmp".to_string()),
            Just("cache/".to_string()),
            Just("\0null\x01ctrl".to_string()),
        ],
    ]
}

fn adversarial_boxignore_file() -> impl Strategy<Value = String> {
    prop::collection::vec(adversarial_boxignore_line(), 0..=16).prop_map(|lines| lines.join("\n"))
}

fn adversarial_basename() -> impl Strategy<Value = String> {
    prop_oneof![
        // General UTF-8 including non-BMP emoji, CJK, RTL, combining marks
        ".{0,80}",
        // Control characters, slashes, trailing spaces/dots, Windows specials
        "[a-zA-Z0-9 ./\\\\:*?\"<>|\\x00-\\x1f\\x7f]{0,64}",
        // Very long (>255 char / >255 byte) basenames
        (256usize..=340usize).prop_flat_map(|n| {
            prop_oneof![
                Just("a".repeat(n)),
                Just("é".repeat(n / 2 + 1)),
                Just("🚀".repeat(n / 2 + 1)),
                Just(format!("{}.pdf", "x".repeat(n))),
            ]
        }),
        // Known edge names & Windows reserved stems
        prop_oneof![
            Just(String::new()),
            Just(".".to_string()),
            Just("..".to_string()),
            Just("CON".to_string()),
            Just("prn.txt".to_string()),
            Just("AUX ".to_string()),
            Just("LPT1.tar.gz".to_string()),
            Just("COM9.".to_string()),
            Just("trailing space ".to_string()),
            Just("trailing.dot.".to_string()),
            Just("report🚀🔥.pdf".to_string()),
            Just("bad\nline\rname.txt".to_string()),
            Just(".openboxsync-namemap.json".to_string()),
            Just(".OPENBOXSYNC-NAMEMAP.JSON".to_string()),
            Just("archive.openboxsync-split".to_string()),
            Just("slash/inside".to_string()),
            Just("back\\slash".to_string()),
            Just("nul\0byte".to_string()),
        ],
    ]
}

fn valid_non_traversal_name() -> impl Strategy<Value = String> {
    adversarial_basename().prop_filter("non-traversal name", |s| !is_traversal_unsafe_name(s))
}

fn hex_string(len: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just(b'0'),
            Just(b'1'),
            Just(b'2'),
            Just(b'3'),
            Just(b'4'),
            Just(b'5'),
            Just(b'6'),
            Just(b'7'),
            Just(b'8'),
            Just(b'9'),
            Just(b'a'),
            Just(b'b'),
            Just(b'c'),
            Just(b'd'),
            Just(b'e'),
            Just(b'f'),
        ],
        len..=len,
    )
    .prop_map(|bytes| String::from_utf8(bytes).unwrap())
}

fn valid_split_manifest_strategy() -> impl Strategy<Value = SplitBackupManifest> {
    (
        "[a-zA-Z0-9_\\-\\. ]{1,32}".prop_filter("valid original_name", |s| {
            validate_manifest_original_name(s).is_ok()
        }),
        1u64..=16_777_216u64,
        prop::collection::vec(
            (
                1u64..=1_048_576u64,
                hex_string(64),
                prop::option::of(hex_string(40)),
            ),
            1..=12,
        ),
        hex_string(64),
        prop::option::of(hex_string(40)),
    )
        .prop_map(
            |(original_name, part_size, raw_parts, whole_sha256, whole_sha1)| {
                let mut offset = 0u64;
                let mut parts = Vec::with_capacity(raw_parts.len());
                for (idx, (size, sha256, sha1)) in raw_parts.into_iter().enumerate() {
                    let one_based = (idx + 1) as u32;
                    parts.push(SplitBackupPartEntry {
                        index: one_based,
                        name: split_part_filename(one_based),
                        offset,
                        size,
                        sha256,
                        box_file_id: Some(format!("bf-{one_based}")),
                        sha1,
                    });
                    offset += size;
                }
                SplitBackupManifest {
                    schema_version: SPLIT_BACKUP_SCHEMA_VERSION,
                    app_version: "0.7.10".to_string(),
                    original_name,
                    total_size: offset,
                    part_size,
                    whole_file_sha256: whole_sha256,
                    whole_file_sha1: whole_sha1,
                    content_modified_at: Some("2026-01-01T00:00:00Z".to_string()),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    parts,
                }
            },
        )
}

fn adversarial_ipc_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        // Pure arbitrary byte sequences
        prop::collection::vec(any::<u8>(), 0..=4096),
        // Biased toward NULs, newlines, CRs, and invalid/partial UTF-8 sequences
        prop::collection::vec(
            prop_oneof![
                Just(0x00u8),
                Just(b'\n'),
                Just(b'\r'),
                Just(b'{'),
                Just(b'}'),
                Just(b'"'),
                Just(0xFFu8),
                Just(0xFEu8),
                Just(0xC0u8),
                Just(0xAFu8),
                Just(0xEDu8),
                Just(0xA0u8),
                Just(0x80u8),
                any::<u8>(),
            ],
            0..=2048,
        ),
    ]
}

// ---------------------------------------------------------------------------
// Suite 1: .boxignore & Glob Parser
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_boxignore_arbitrary_utf8_never_panics_and_evaluators_agree(
        dir_rel in prop_oneof![Just(String::new()), "[a-zA-Z0-9_./-]{0,32}"],
        content in adversarial_boxignore_file(),
        parent in prop_oneof![Just(String::new()), "[a-zA-Z0-9_-]{1,12}", "[a-zA-Z0-9_-]{1,8}/[a-zA-Z0-9_-]{1,8}"],
        child in "[a-zA-Z0-9_. \\-\\[\\]]{1,24}",
        raw_rel in ".{0,64}",
        is_dir in any::<bool>(),
    ) {
        let mut filter = IgnoreFilter::empty();
        filter.add_boxignore_file(&dir_rel, &content);

        // Exercise user-pattern validation and concrete prefix extraction on every line.
        for line in content.lines() {
            let _ = validate_user_ignore_pattern(line);
            let _ = extract_concrete_pattern_prefix(line);
            let _ = filter.add_custom_pattern(line, IgnoreRuleLayer::Boxignore { dir_rel: String::new() });
        }

        // Normalization invariants on arbitrary UTF-8 paths.
        let norm1 = normalize_rel_path(&raw_rel);
        let norm2 = normalize_rel_path(&norm1);
        prop_assert_eq!(&norm1, &norm2);
        let norm_cow = normalize_rel_path_cow(&raw_rel);
        prop_assert_eq!(norm_cow.as_ref(), norm1.as_str());

        // `should_ignore_local` and `evaluate_local_detailed` must always agree on arbitrary paths.
        let ignored_raw = filter.should_ignore_local(&raw_rel, is_dir);
        let detailed_raw = filter.evaluate_local_detailed(&raw_rel, is_dir);
        prop_assert_eq!(ignored_raw, detailed_raw.ignored);

        // Clean normalized `parent/child` consistency between full evaluator and direct-child fast path.
        let norm_rel = if parent.is_empty() {
            child.clone()
        } else {
            format!("{parent}/{child}")
        };
        let parent_ignored = !parent.is_empty() && filter.should_ignore_local(&parent, true);
        let full_ignored = filter.should_ignore_local(&norm_rel, is_dir);
        let detailed = filter.evaluate_local_detailed(&norm_rel, is_dir);
        prop_assert_eq!(full_ignored, detailed.ignored);

        if !parent_ignored {
            let direct_ignored = filter.should_ignore_direct_child(&norm_rel, &child, is_dir);
            prop_assert_eq!(
                direct_ignored,
                full_ignored,
                "direct-child evaluator diverged from full evaluator on '{}' (is_dir={})",
                norm_rel,
                is_dir
            );
            if !is_dir && filter.matches_fast_unconditional_direct_child(&norm_rel, &child) {
                prop_assert!(
                    full_ignored,
                    "fast unconditional direct-child hit must imply should_ignore_local=true on '{}'",
                    norm_rel
                );
            }
        }
    }

    #[test]
    fn prop_boxignore_comment_negation_and_dir_only_semantics(
        keep_stem in "[a-z0-9]{2,10}",
        drop_stem in "[a-z0-9]{2,10}",
        ext in prop_oneof![Just("log"), Just("tmp"), Just("bak"), Just("dat")],
        dir_name in "[a-z0-9]{2,10}",
    ) {
        prop_assume!(keep_stem != drop_stem);
        let keep_file = format!("{keep_stem}.{ext}");
        let drop_file = format!("{drop_stem}.{ext}");

        // 1. Comment line must never ignore a matching file.
        let mut comment_only = IgnoreFilter::empty();
        comment_only.add_boxignore_file("", &format!("# *.{ext}\n   # {drop_file}\n"));
        prop_assert!(!comment_only.should_ignore_local(&drop_file, false));

        // 2. Wildcard + trailing negation un-ignores only the negated file.
        let mut neg_filter = IgnoreFilter::empty();
        neg_filter.add_boxignore_file("", &format!("*.{ext}\n!{keep_file}\n"));
        prop_assert!(neg_filter.should_ignore_local(&drop_file, false));
        prop_assert!(!neg_filter.should_ignore_local(&keep_file, false));

        // 3. Trailing-slash directory rule ignores directory & children, not a regular file of same name.
        let mut dir_filter = IgnoreFilter::empty();
        dir_filter.add_boxignore_file("", &format!("{dir_name}/\n"));
        let nested_in_dir = format!("{dir_name}/nested.txt");
        prop_assert!(dir_filter.should_ignore_local(&dir_name, true));
        prop_assert!(dir_filter.should_ignore_local(&nested_in_dir, false));
        prop_assert!(!dir_filter.should_ignore_local(&dir_name, false));
    }
}

// ---------------------------------------------------------------------------
// Suite 2: safe_namemap Codec & Manifest Decoder
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_safe_namemap_encode_always_box_and_windows_legal_and_deterministic(
        raw in adversarial_basename(),
        is_folder in any::<bool>(),
        preexisting in prop::collection::vec("[a-z0-9_.\\-]{1,24}", 0..=8),
    ) {
        let item_type = if is_folder {
            ItemType::Folder
        } else {
            ItemType::File
        };
        let existing_lower: HashSet<String> = preexisting.iter().map(|s| s.to_lowercase()).collect();

        let tag = sha256_name_tag(&raw);
        prop_assert_eq!(tag.len(), 8);
        prop_assert!(tag.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));

        let encoded = encode_safe_box_name(&raw, item_type, &existing_lower);
        let encoded_again = encode_safe_box_name(&raw, item_type, &existing_lower);
        prop_assert_eq!(&encoded, &encoded_again);
        prop_assert!(encoded.contains(&tag));
        prop_assert!(encoded.chars().count() <= 255);
        prop_assert!(encoded.len() <= 255);
        prop_assert!(validate_box_item_name(&encoded).is_ok(), "invalid Box name: {}", encoded);
        prop_assert!(validate_windows_component_name(&encoded).is_ok(), "invalid Windows name: {}", encoded);
        prop_assert!(!is_reserved_namemap_filename(&encoded));
        prop_assert!(!is_split_backup_folder_name(&encoded));
        prop_assert!(!existing_lower.contains(&encoded.to_lowercase()));

        // WAF gzip encoder satisfies the same Box/Windows/length/determinism invariants.
        let waf = encode_safe_waf_gzip_box_name(&raw, &existing_lower);
        let waf_again = encode_safe_waf_gzip_box_name(&raw, &existing_lower);
        prop_assert_eq!(&waf, &waf_again);
        prop_assert!(waf.contains(&tag));
        prop_assert!(waf.ends_with(".gz"));
        prop_assert!(waf.chars().count() <= 255);
        prop_assert!(waf.len() <= 255);
        prop_assert!(validate_box_item_name(&waf).is_ok(), "invalid WAF Box name: {}", waf);
        prop_assert!(validate_windows_component_name(&waf).is_ok(), "invalid WAF Windows name: {}", waf);
        prop_assert!(!existing_lower.contains(&waf.to_lowercase()));
    }

    #[test]
    fn prop_safe_namemap_manifest_roundtrip_case_collisions_and_decode(
        names in prop::collection::vec((valid_non_traversal_name(), any::<bool>()), 1..=8),
        case_insensitive_fs in any::<bool>(),
        windows_rules in any::<bool>(),
    ) {
        // Ensure distinct original names in the batch while permitting case-only collisions.
        let mut seen_exact = HashSet::new();
        let mut existing_lower = HashSet::new();
        let mut entries = BTreeMap::new();
        let mut box_entries = Vec::new();

        for (idx, (orig, is_folder)) in names.into_iter().enumerate() {
            if !seen_exact.insert(orig.clone()) {
                continue;
            }
            let item_type = if is_folder {
                ItemType::Folder
            } else {
                ItemType::File
            };
            let box_name = encode_safe_box_name(&orig, item_type, &existing_lower);
            prop_assert!(existing_lower.insert(box_name.to_lowercase()));
            let reason = NameMapReason::classify_local_name(&orig);
            entries.insert(
                box_name.clone(),
                BackupNameMapEntry {
                    original_name: orig.clone(),
                    item_type,
                    reason,
                    sha256_tag: sha256_name_tag(&orig),
                    content_encoding: None,
                    original_size: None,
                    original_sha256: None,
                    original_sha1: None,
                },
            );
            box_entries.push(BoxEntry {
                id: format!("item-{idx}"),
                item_type: if is_folder { "folder" } else { "file" }.to_string(),
                name: box_name,
                size: if is_folder { None } else { Some(128) },
                sha1: None,
                etag: Some("1".to_string()),
                modified_at: None,
                content_modified_at: None,
                parent: None,
                path_collection: None,
                item_status: Some("active".to_string()),
            });
        }

        let manifest = BackupNameMapManifest::new(entries);
        prop_assert!(manifest.validate_strict().is_ok());

        let json_bytes = serde_json::to_vec(&manifest).unwrap();
        let parsed = BackupNameMapManifest::parse_bytes(&json_bytes).unwrap();
        prop_assert_eq!(&parsed, &manifest);
        prop_assert!(parsed.validate_strict().is_ok());

        let expected_len = box_entries.len();
        let (decoded, _warnings) = decode_folder_children_with_manifest(
            box_entries,
            &parsed,
            case_insensitive_fs,
            windows_rules,
        );
        prop_assert_eq!(decoded.len(), expected_len);

        let mut claimed = HashSet::new();
        for child in &decoded {
            prop_assert!(
                !is_traversal_unsafe_name(&child.logical_name),
                "decoded traversal name: {}",
                child.logical_name
            );
            let key = if case_insensitive_fs {
                child.logical_name.to_lowercase()
            } else {
                child.logical_name.clone()
            };
            prop_assert!(
                claimed.insert(key),
                "collision in decoded children under case_insensitive_fs={}",
                case_insensitive_fs
            );
        }
    }

    #[test]
    fn prop_safe_namemap_parse_bytes_arbitrary_and_tampered_never_panics(
        raw_bytes in prop::collection::vec(any::<u8>(), 0..=4096),
        bad_schema in (0u32..10u32).prop_filter("non-v1 schema", |&v| v != BACKUP_NAMEMAP_SCHEMA_VERSION),
        bad_orig in prop_oneof![
            Just(String::new()),
            Just(".".to_string()),
            Just("..".to_string()),
            Just("sub/escape".to_string()),
            Just("../etc/passwd".to_string()),
            Just("nul\0file".to_string()),
        ],
        bad_tag in prop_oneof![
            Just(String::new()),
            Just("1234567".to_string()),
            Just("123456789".to_string()),
            Just("zzzzzzzz".to_string()),
        ],
    ) {
        // 1. Arbitrary random bytes must never panic.
        if let Ok(m) = BackupNameMapManifest::parse_bytes(&raw_bytes) {
            prop_assert_eq!(m.schema_version, BACKUP_NAMEMAP_SCHEMA_VERSION);
            let _ = m.validate_strict();
        }

        // 2. Wrong schema version must be rejected.
        let mut wrong_ver = BackupNameMapManifest::new(BTreeMap::new());
        wrong_ver.schema_version = bad_schema;
        let wrong_bytes = serde_json::to_vec(&wrong_ver).unwrap();
        prop_assert!(matches!(
            BackupNameMapManifest::parse_bytes(&wrong_bytes),
            Err(SafeNameMapError::InvalidManifest(_))
        ));

        // 3. Traversal original_name must fail strict validation and fall back safely in decoder.
        let mut trav_entries = BTreeMap::new();
        trav_entries.insert(
            "safe.obs-name-01234567.txt".to_string(),
            BackupNameMapEntry {
                original_name: bad_orig,
                item_type: ItemType::File,
                reason: NameMapReason::InvalidName,
                sha256_tag: "01234567".to_string(),
                content_encoding: None,
                original_size: None,
                original_sha256: None,
                original_sha1: None,
            },
        );
        let trav_manifest = BackupNameMapManifest::new(trav_entries);
        prop_assert!(matches!(
            trav_manifest.validate_strict(),
            Err(SafeNameMapError::InvalidManifest(_))
        ));
        let (decoded, warnings) = decode_folder_children_with_manifest(
            vec![BoxEntry {
                id: "f-trav".to_string(),
                item_type: "file".to_string(),
                name: "safe.obs-name-01234567.txt".to_string(),
                size: Some(10),
                sha1: None,
                etag: Some("1".to_string()),
                modified_at: None,
                content_modified_at: None,
                parent: None,
                path_collection: None,
                item_status: Some("active".to_string()),
            }],
            &trav_manifest,
            false,
            false,
        );
        prop_assert_eq!(decoded.len(), 1);
        prop_assert!(decoded[0].content_wrapper.is_none());
        prop_assert!(
            warnings.iter().any(|w| w.contains("rejecting tampered")),
            "expected tamper rejection warning, got: {:?}",
            warnings
        );
        // Downstream restore guard must reject the unsafe decoded name rather than writing it.
        prop_assert!(
            resolve_safe_restore_filename(&decoded[0].logical_name, &decoded[0].box_entry.name)
                .is_err()
        );

        // 4. Invalid sha256_tag must fail strict validation.
        let mut bad_tag_entries = BTreeMap::new();
        bad_tag_entries.insert(
            "safe.obs-name-01234567.txt".to_string(),
            BackupNameMapEntry {
                original_name: "ok.txt".to_string(),
                item_type: ItemType::File,
                reason: NameMapReason::InvalidName,
                sha256_tag: bad_tag,
                content_encoding: None,
                original_size: None,
                original_sha256: None,
                original_sha1: None,
            },
        );
        let bad_tag_manifest = BackupNameMapManifest::new(bad_tag_entries);
        prop_assert!(matches!(
            bad_tag_manifest.validate_strict(),
            Err(SafeNameMapError::InvalidManifest(_))
        ));
    }
}

#[test]
fn test_safe_namemap_parse_bytes_rejects_oversized_payload_above_cap() {
    let oversized = vec![b' '; MAX_BACKUP_NAMEMAP_BYTES + 1];
    let err = BackupNameMapManifest::parse_bytes(&oversized)
        .expect_err("oversized namemap manifest must be rejected");
    assert!(matches!(err, SafeNameMapError::InvalidManifest(_)));
}

// ---------------------------------------------------------------------------
// Suite 3: IPC read_line_capped & JSON Framing
// ---------------------------------------------------------------------------

#[test]
fn prop_ipc_read_line_capped_enforces_cap_on_arbitrary_bytes_nuls_and_utf8() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    proptest!(
        fast_proptest_config(),
        |(data in adversarial_ipc_bytes(), cap in 1usize..=2048usize, chunk_size in 1usize..=128usize)| {
            let mut reader = BufReader::with_capacity(
                chunk_size.clamp(8, 64),
                ChunkedSliceReader::new(data.clone(), chunk_size),
            );
            let mut out = Vec::new();
            let res = rt.block_on(read_line_capped(&mut reader, &mut out, cap));

            // Always strictly bounded output buffer regardless of Ok/Err.
            prop_assert!(
                out.len() <= cap,
                "read_line_capped exceeded cap: {} > {}",
                out.len(),
                cap
            );

            let first_nl = data.iter().position(|&b| b == b'\n');
            match first_nl {
                Some(pos) if pos < cap => {
                    let n = res.expect("line within cap must succeed");
                    prop_assert_eq!(n, pos + 1);
                    prop_assert_eq!(out.as_slice(), &data[..=pos]);
                }
                None if data.len() <= cap => {
                    let n = res.expect("truncated stream within cap must succeed");
                    prop_assert_eq!(n, data.len());
                    prop_assert_eq!(out.as_slice(), data.as_slice());
                }
                _ => {
                    prop_assert!(
                        matches!(res, Err(IpcError::MessageTooLarge)),
                        "expected MessageTooLarge for cap={}, len={}, first_nl={:?}, got {:?}",
                        cap,
                        data.len(),
                        first_nl,
                        res
                    );
                }
            }

            // Parsing arbitrary/NUL/invalid-UTF-8 line bytes as IPC JSON must never panic.
            let _ = serde_json::from_slice::<IpcRequest>(&out);
            let _ = serde_json::from_slice::<IpcResponse>(&out);
        }
    );
}

#[test]
fn prop_ipc_json_line_roundtrip_and_exact_cap_boundary() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    proptest!(
        fast_proptest_config(),
        |(
            folder_id in ".{0,64}",
            marker in prop::option::of(".{0,64}"),
            limit in 0u64..=10000u64,
            code in ".{0,32}",
            message in ".{0,256}",
            chunk_size in 1usize..=64usize,
        )| {
            let req = IpcRequest::ListBoxFolder {
                folder_id,
                marker,
                limit,
            };
            let mut req_line = serde_json::to_vec(&req).unwrap();
            prop_assert!(!req_line.contains(&b'\n'), "serialized JSON must not contain raw newlines");
            req_line.push(b'\n');

            let mut out = Vec::new();
            let mut reader = BufReader::new(ChunkedSliceReader::new(req_line.clone(), chunk_size));
            let n = rt.block_on(read_line_capped(&mut reader, &mut out, req_line.len())).unwrap();
            prop_assert_eq!(n, req_line.len());
            let decoded_req: IpcRequest = serde_json::from_slice(&out).unwrap();
            prop_assert_eq!(decoded_req, req);

            // Cap of `len - 1` must strictly reject the exact same framed message.
            let mut tight_reader = BufReader::new(ChunkedSliceReader::new(req_line.clone(), chunk_size));
            let tight_res = rt.block_on(read_line_capped(&mut tight_reader, &mut out, req_line.len() - 1));
            prop_assert!(matches!(tight_res, Err(IpcError::MessageTooLarge)));

            // Same check for `IpcResponse::Error` and `IpcResponse::Ok(Pong)`.
            let resp = IpcResponse::Error { code, message };
            let mut resp_line = serde_json::to_vec(&resp).unwrap();
            prop_assert!(!resp_line.contains(&b'\n'));
            resp_line.push(b'\n');
            let mut resp_reader = BufReader::new(ChunkedSliceReader::new(resp_line.clone(), chunk_size));
            let rn = rt.block_on(read_line_capped(&mut resp_reader, &mut out, resp_line.len())).unwrap();
            prop_assert_eq!(rn, resp_line.len());
            let decoded_resp: IpcResponse = serde_json::from_slice(&out).unwrap();
            prop_assert_eq!(decoded_resp, resp);

            let pong = IpcResponse::Ok(IpcPayload::Pong { pid: 42 });
            let mut pong_line = serde_json::to_vec(&pong).unwrap();
            pong_line.push(b'\n');
            let mut pong_reader = BufReader::new(ChunkedSliceReader::new(pong_line.clone(), chunk_size));
            rt.block_on(read_line_capped(&mut pong_reader, &mut out, pong_line.len())).unwrap();
            let decoded_pong: IpcResponse = serde_json::from_slice(&out).unwrap();
            prop_assert_eq!(decoded_pong, pong);
        }
    );
}

#[tokio::test]
async fn test_ipc_read_line_capped_rejects_over_4mib_streaming_without_oom() {
    const FOUR_MIB: usize = 4 * 1024 * 1024;
    let bytes_read = Arc::new(AtomicUsize::new(0));
    let stream = RepeatingStreamReader {
        remaining: 8 * 1024 * 1024,
        byte: b'A',
        bytes_read: Arc::clone(&bytes_read),
    };
    let mut reader = BufReader::with_capacity(8192, stream);
    let mut out = Vec::new();
    let err = read_line_capped(&mut reader, &mut out, FOUR_MIB)
        .await
        .expect_err("line exceeding 4 MiB cap must return MessageTooLarge");
    assert!(matches!(err, IpcError::MessageTooLarge));
    assert!(
        out.len() <= FOUR_MIB,
        "output buffer must never exceed cap ({} > {})",
        out.len(),
        FOUR_MIB
    );
    let consumed = bytes_read.load(Ordering::Relaxed);
    assert!(
        consumed <= FOUR_MIB + 16 * 1024,
        "streaming cap must stop reading promptly instead of draining 8 MiB (read {consumed} bytes)"
    );
}

// ---------------------------------------------------------------------------
// Suite 4: split_backup & restore Manifests / Safe Component Validation
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_split_backup_manifest_roundtrip_and_tamper_rejection(
        manifest in valid_split_manifest_strategy(),
        bad_schema in (0u32..10u32).prop_filter("non-v1", |&v| v != SPLIT_BACKUP_SCHEMA_VERSION),
        bad_orig in prop_oneof![
            Just(String::new()),
            Just(".".to_string()),
            Just("..".to_string()),
            Just("dir/file.bin".to_string()),
            Just("bad\0name.bin".to_string()),
        ],
        bad_part_name in prop_oneof![
            Just(String::new()),
            Just(".".to_string()),
            Just("..".to_string()),
            Just("sub/part.0001".to_string()),
            Just("sub\\part.0001".to_string()),
            Just("part:0001".to_string()),
            Just("part\0.0001".to_string()),
            Just("part\x07.0001".to_string()),
            Just("CON".to_string()),
            Just("NUL.part".to_string()),
        ],
        bad_hex in prop_oneof![
            Just(String::new()),
            Just("abcd".to_string()),
            Just("g".repeat(64)),
            Just("a".repeat(63)),
            Just("a".repeat(65)),
        ],
    ) {
        // 1. Valid generated manifest validates and JSON round-trips cleanly.
        prop_assert!(manifest.validate().is_ok());
        let json = serde_json::to_vec(&manifest).unwrap();
        let parsed: SplitBackupManifest = serde_json::from_slice(&json).unwrap();
        prop_assert_eq!(&parsed, &manifest);
        prop_assert!(parsed.validate().is_ok());

        // 2. Bad schema_version rejected.
        let mut m = manifest.clone();
        m.schema_version = bad_schema;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        // 3. Traversal original_name rejected.
        let mut m = manifest.clone();
        m.original_name = bad_orig;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        // 4. Zero total_size or mismatched total_size rejected.
        let mut m = manifest.clone();
        m.total_size = 0;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));
        let mut m = manifest.clone();
        m.total_size = m.total_size.saturating_add(1);
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        // 5. Zero part_size rejected.
        let mut m = manifest.clone();
        m.part_size = 0;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        // 6. Empty parts rejected.
        let mut m = manifest.clone();
        m.parts.clear();
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        // 7. Tampered part index, offset, zero size, unsafe part name, bad SHA-256/SHA-1 rejected.
        let mut m = manifest.clone();
        m.parts[0].index = 99;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        let mut m = manifest.clone();
        m.parts[0].offset = 1;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        let mut m = manifest.clone();
        m.parts[0].size = 0;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        let mut m = manifest.clone();
        m.parts[0].name = bad_part_name;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        let mut m = manifest.clone();
        m.parts[0].sha256 = bad_hex.clone();
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        let mut m = manifest.clone();
        m.whole_file_sha256 = bad_hex;
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        let mut m = manifest.clone();
        m.parts[0].sha1 = Some("not-40-hex".to_string());
        prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));

        // 8. Duplicate part names rejected when >= 2 parts exist.
        if manifest.parts.len() >= 2 {
            let mut m = manifest.clone();
            m.parts[1].name = m.parts[0].name.clone();
            prop_assert!(matches!(m.validate(), Err(SplitBackupError::InvalidManifest(_))));
        }
    }

    #[test]
    fn prop_split_manifest_arbitrary_bytes_and_restore_names_never_panic(
        raw_bytes in prop::collection::vec(any::<u8>(), 0..=4096),
        orig_name in adversarial_basename(),
        fallback_name in adversarial_basename(),
    ) {
        // Arbitrary byte stream parsed as SplitBackupManifest + validated must never panic.
        if let Ok(manifest) = serde_json::from_slice::<SplitBackupManifest>(&raw_bytes) {
            if manifest.validate().is_ok() {
                prop_assert_eq!(manifest.schema_version, SPLIT_BACKUP_SCHEMA_VERSION);
                prop_assert!(!manifest.parts.is_empty());
                let sum: u64 = manifest.parts.iter().map(|p| p.size).sum();
                prop_assert_eq!(sum, manifest.total_size);
                prop_assert!(validate_manifest_original_name(&manifest.original_name).is_ok());
            }
        }

        // `split_folder_name_for` always respects Box's 255-char ceiling and split suffix.
        let split_dir = split_folder_name_for(&orig_name);
        prop_assert!(split_dir.chars().count() <= 255);
        prop_assert!(split_dir.ends_with(SPLIT_BACKUP_FOLDER_SUFFIX));
        prop_assert_eq!(is_split_backup_folder_name(&split_dir), !orig_name.is_empty());

        // Restore path component safety invariants.
        if is_safe_restore_component(&orig_name) {
            prop_assert!(!orig_name.is_empty());
            prop_assert_ne!(orig_name.as_str(), ".");
            prop_assert_ne!(orig_name.as_str(), "..");
            prop_assert!(!orig_name.contains('/'));
            prop_assert!(!orig_name.contains('\\'));
            prop_assert!(!orig_name.contains('\0'));
        }

        if let Ok((chosen, _warn)) = resolve_safe_restore_filename(&orig_name, &fallback_name) {
            prop_assert!(
                is_safe_restore_component(&chosen),
                "resolve_safe_restore_filename emitted unsafe path component: '{}'",
                chosen
            );
        }
    }
}
