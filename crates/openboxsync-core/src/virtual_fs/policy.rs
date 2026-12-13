//! Cross-platform `OnlineOnly` virtual filesystem configuration, caller anti-storm policy
//! (Linux `/proc` thumbnailers/indexers + Windows Defender / Windows Search process images),
//! and negative-lookup short-circuit rules.

use crate::hydration::is_thumbnailer_or_indexer_comm;
use std::sync::Arc;
use std::time::Duration;

/// Maximum metadata cache entries (`<= 50,000` nodes) held in RAM per `OnlineOnly` mount.
pub const DEFAULT_MAX_METADATA_ENTRIES: usize = 50_000;

/// Default TTL (`10 min`) before a cached remote folder listing triggers background stale-while-revalidate
/// (while `/2.0/events` pushes active invalidations immediately).
pub const DEFAULT_DIR_CACHE_TTL: Duration = Duration::from_secs(600);

/// Default coalesce window on newly created non-ignored files so editor `close(tmp)` + `rename(tmp, target)`
/// sequences coalesce cleanly into a single in-place version upload on `target`'s `box_file_id`.
pub const DEFAULT_NEW_FILE_FLUSH_COALESCE: Duration = Duration::from_millis(120);

/// Default file size (`20 MiB`) at or above which on-demand hydrations emit progress/cancel notifications.
pub const DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;

/// Default minimum elapsed download duration (`1.8s`) before emitting a slow-download popup in desktop runs.
pub const DEFAULT_DESKTOP_HYDRATION_NOTIFY_DELAY: Duration = Duration::from_millis(1800);

pub const VIRTUAL_NOINDEX_FILENAME: &str = ".noindex";
pub const XDG_ROBOTS_INDEX_XATTR: &str = "user.xdg.robots.index";

/// Windows background scanner/indexer executables blocked from triggering automatic hydration storms
/// on unpinned `OnlineOnly` files above the user's thumbnailer/indexer size guard.
pub const WINDOWS_BACKGROUND_SCANNER_IMAGES: &[&str] = &[
    "msmpeng.exe",
    "searchprotocolhost.exe",
    "searchindexer.exe",
    "searchfilterhost.exe",
    "dllhost.exe",
];

pub type CallerCommResolver = Arc<dyn Fn(u32) -> Option<String> + Send + Sync>;

#[derive(Clone)]
pub struct OnlineOnlyMountConfig {
    pub max_metadata_entries: usize,
    pub dir_cache_ttl: Duration,
    pub new_file_flush_coalesce: Duration,
    pub hydration_notify_threshold_bytes: u64,
    pub hydration_notify_min_elapsed: Duration,
    pub caller_comm_resolver: Option<CallerCommResolver>,
}

impl Default for OnlineOnlyMountConfig {
    fn default() -> Self {
        Self {
            max_metadata_entries: DEFAULT_MAX_METADATA_ENTRIES,
            dir_cache_ttl: DEFAULT_DIR_CACHE_TTL,
            new_file_flush_coalesce: DEFAULT_NEW_FILE_FLUSH_COALESCE,
            hydration_notify_threshold_bytes: DEFAULT_HYDRATION_NOTIFY_THRESHOLD_BYTES,
            hydration_notify_min_elapsed: Duration::ZERO,
            caller_comm_resolver: None,
        }
    }
}

/// Returns `true` for FreeDesktop Trash probe directory names (`.Trash` and `.Trash-<uid>`).
pub fn is_freedesktop_trash_probe_name(name: &str) -> bool {
    name == ".Trash"
        || name
            .strip_prefix(".Trash-")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Classifies a Linux FUSE caller from its thread `comm` (`/proc/<tid>/comm`), process leader
/// `comm` (`/proc/<tgid>/comm`), and NUL-delimited `/proc/<tgid>/cmdline`.
pub fn classify_proc_caller_identity(
    thread_comm: Option<&str>,
    process_comm: Option<&str>,
    cmdline_nul_bytes: Option<&[u8]>,
) -> Option<String> {
    let t_clean = thread_comm.map(str::trim).filter(|s| !s.is_empty());
    let p_clean = process_comm.map(str::trim).filter(|s| !s.is_empty());

    let is_kio_host = [p_clean, t_clean].into_iter().flatten().any(|c| {
        c.eq_ignore_ascii_case("kioworker")
            || c.eq_ignore_ascii_case("kioslave5")
            || c.eq_ignore_ascii_case("kioslave")
    });

    if is_kio_host {
        if let Some(raw_cmd) = cmdline_nul_bytes.filter(|b| !b.is_empty()) {
            let joined_lower = raw_cmd
                .split(|&b| b == 0)
                .filter(|seg| !seg.is_empty())
                .map(|seg| String::from_utf8_lossy(seg).to_ascii_lowercase())
                .collect::<Vec<_>>();
            let cmdline_is_kio = joined_lower
                .first()
                .is_some_and(|arg0| arg0.contains("kioworker") || arg0.contains("kioslave"));
            if cmdline_is_kio {
                let is_kio_crawler = joined_lower.iter().any(|arg| {
                    arg.contains("thumbnail")
                        || arg.contains("baloo")
                        || arg.contains("filenamesearch")
                        || arg.contains("recentlyused")
                        || arg.contains("activities")
                });
                if is_kio_crawler {
                    return Some("kio_thumbnail".to_string());
                }
                return Some("kioworker:file".to_string());
            }
        }
        return Some("kioworker".to_string());
    }

    if let Some(tc) = t_clean {
        if is_thumbnailer_or_indexer_comm(tc) {
            return Some(tc.to_string());
        }
    }
    if let Some(pc) = p_clean {
        if is_thumbnailer_or_indexer_comm(pc) {
            return Some(pc.to_string());
        }
    }

    p_clean.or(t_clean).map(str::to_string)
}

/// Returns `true` when a Windows executable path or image name (`CF_CALLBACK_INFO.ImagePath`)
/// belongs to a background scanner/indexer that should not auto-hydrate large unpinned cloud files.
pub fn is_windows_background_scanner_process(image_or_path: &str) -> bool {
    let leaf = image_or_path
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if leaf.is_empty() {
        return false;
    }
    WINDOWS_BACKGROUND_SCANNER_IMAGES
        .iter()
        .any(|cand| leaf.eq_ignore_ascii_case(cand))
}

/// Unified cross-platform caller anti-storm predicate for unpinned `OnlineOnly` files.
pub fn is_background_hydration_blocked_caller(caller_identity: &str) -> bool {
    is_thumbnailer_or_indexer_comm(caller_identity)
        || is_windows_background_scanner_process(caller_identity)
}
