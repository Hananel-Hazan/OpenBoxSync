//! Box shared-link policy, capability models, generalized Box Web URLs, and
//! zero-GUI-bloat cross-platform clipboard helpers.

use crate::auth::BoxCloudEndpoints;
use crate::paths::RealUserHome;
use serde::de::Deserializer;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use thiserror::Error;
use url::Url;

/// Maximum number of items processed in a single multi-select `Copy Box Link` request.
pub const MAX_SHARE_LINK_BATCH: usize = 20;

/// Maximum number of browser tabs opened in a single multi-select `Open on Box Website` request
/// to guard against accidental tab bombs.
pub const MAX_OPEN_WEB_BATCH: usize = 5;

/// Thresholds for uploading brand-new unsynced local folder contents inline before returning a
/// folder share link; larger folders still return the created folder's link immediately while
/// queueing the remaining file uploads in the background.
pub const MAX_FOLDER_INLINE_UPLOAD_FILES: usize = 25;
pub const MAX_FOLDER_INLINE_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;

/// Replaceable desktop notification slot shared across sharing/web-open progress and completion.
pub const SHARE_ACTION_NOTIFY_SLOT: &str = "openboxsync:share_action";

/// Box REST API v2.0 `fields` parameter for item-level shared-link & permission queries.
pub const BOX_SHARE_ITEM_FIELDS: &str = "id,type,name,parent,shared_link,permissions,allowed_shared_link_access_levels,allowed_invitee_roles";

/// Box REST API v2.0 `fields` parameter for lightweight mount-time folder capability probing.
pub const BOX_FOLDER_CAPABILITY_FIELDS: &str =
    "id,type,name,permissions,allowed_shared_link_access_levels,allowed_invitee_roles";

/// Box shared-link access level (`open`, `company`, or `collaborators`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedLinkAccess {
    /// Anyone with the link (public). Automatically steps down when an organization blocks public links.
    #[default]
    Open,
    /// People in the same Box organization / enterprise.
    Company,
    /// Invited collaborators only (private).
    Collaborators,
}

impl SharedLinkAccess {
    pub const ALL: [Self; 3] = [Self::Open, Self::Company, Self::Collaborators];

    /// Box REST API v2.0 JSON value for `shared_link.access`.
    pub fn as_box_api_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Company => "company",
            Self::Collaborators => "collaborators",
        }
    }

    /// Human-friendly label for Settings UI and CLI output.
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Public (Anyone with the link)",
            Self::Company => "Organization only (Company)",
            Self::Collaborators => "Invited people only (Private)",
        }
    }

    /// Plain-English description for Settings tooltips and help text.
    pub fn description(self) -> &'static str {
        match self {
            Self::Open => {
                "New links can be opened by anyone with the URL (automatically steps down if your Box organization restricts public links)."
            }
            Self::Company => {
                "New links can only be opened by people signed into your Box organization."
            }
            Self::Collaborators => {
                "New links can only be opened by people explicitly invited to the file or folder."
            }
        }
    }

    /// Short plain-English privacy phrase used in desktop notifications.
    pub fn notification_phrase(self) -> &'static str {
        match self {
            Self::Open => "public Box link",
            Self::Company => "organization-only Box link",
            Self::Collaborators => "private Box link (invited people only)",
        }
    }

    /// Strict parser for CLI arguments and API inputs.
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" | "public" | "anyone" => Ok(Self::Open),
            "company" | "org" | "organization" => Ok(Self::Company),
            "collaborators" | "collaborator" | "private" | "invited" => Ok(Self::Collaborators),
            other => Err(format!(
                "invalid shared link access `{other}` (expected `open`, `company`, or `collaborators`)"
            )),
        }
    }

    /// Lossy parser for persisted SQLite `meta` values.
    pub fn parse_lossy(raw: &str) -> Self {
        Self::parse_strict(raw).unwrap_or_default()
    }

    /// Ordered downward fallback candidates starting at `self` (never widens privacy beyond `self`).
    pub fn step_down_candidates(self) -> &'static [Self] {
        match self {
            Self::Open => &[Self::Open, Self::Company, Self::Collaborators],
            Self::Company => &[Self::Company, Self::Collaborators],
            Self::Collaborators => &[Self::Collaborators],
        }
    }
}

/// Selects the widest effective access level at or below `preferred` permitted by `allowed`.
///
/// Guarantees OpenBoxSync NEVER widens link privacy beyond `preferred` (for example, preferring
/// `Company` will never silently create an `Open` link). Returns `None` if `allowed` permits no
/// access level at or below `preferred` (such as when link sharing is disabled by enterprise admin).
pub fn select_effective_link_access(
    preferred: SharedLinkAccess,
    allowed: &[SharedLinkAccess],
) -> Option<SharedLinkAccess> {
    if allowed.is_empty() {
        return None;
    }
    preferred
        .step_down_candidates()
        .iter()
        .copied()
        .find(|cand| allowed.contains(cand))
}

/// Box item `permissions` subset relevant to sharing and future collaboration dialogs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxItemPermissions {
    #[serde(default)]
    pub can_share: Option<bool>,
    #[serde(default)]
    pub can_set_share_access: Option<bool>,
    #[serde(default)]
    pub can_invite_collaborator: Option<bool>,
    #[serde(default)]
    pub can_download: Option<bool>,
    #[serde(default)]
    pub can_upload: Option<bool>,
}

/// Box `shared_link.permissions` object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxSharedLinkPermissions {
    #[serde(default)]
    pub can_download: Option<bool>,
    #[serde(default)]
    pub can_preview: Option<bool>,
    #[serde(default)]
    pub can_edit: Option<bool>,
}

/// Box REST API v2.0 `shared_link` object returned on files and folders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxSharedLink {
    pub url: String,
    #[serde(default)]
    pub download_url: Option<String>,
    #[serde(default)]
    pub vanity_url: Option<String>,
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub effective_access: Option<String>,
    #[serde(default)]
    pub effective_permission: Option<String>,
    #[serde(default)]
    pub is_password_enabled: bool,
    #[serde(default)]
    pub unshared_at: Option<String>,
    #[serde(default)]
    pub permissions: Option<BoxSharedLinkPermissions>,
}

impl BoxSharedLink {
    /// Returns the active effective access level (`effective_access` preferred over `access`).
    pub fn effective_access_level(&self) -> Option<SharedLinkAccess> {
        self.effective_access
            .as_deref()
            .or(self.access.as_deref())
            .and_then(|raw| SharedLinkAccess::parse_strict(raw).ok())
    }
}

fn deserialize_string_or_u64<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNum {
        Str(String),
        Num(u64),
    }

    match StringOrNum::deserialize(deserializer)? {
        StringOrNum::Str(s) => Ok(s),
        StringOrNum::Num(n) => Ok(n.to_string()),
    }
}

fn deserialize_optional_string_or_u64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OptVal {
        Str(String),
        Num(u64),
    }

    Option::<OptVal>::deserialize(deserializer).map(|opt| {
        opt.map(|v| match v {
            OptVal::Str(s) => s,
            OptVal::Num(n) => n.to_string(),
        })
    })
}

/// Minimal Box parent folder reference deserialized from `parent` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxShareParentRef {
    #[serde(deserialize_with = "deserialize_string_or_u64")]
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// Box REST API v2.0 item metadata with sharing fields (`shared_link`, `permissions`,
/// `allowed_shared_link_access_levels`, `allowed_invitee_roles`, `parent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxItemShareMetadata {
    #[serde(deserialize_with = "deserialize_string_or_u64")]
    pub id: String,
    #[serde(rename = "type", default)]
    pub item_type: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub parent: Option<BoxShareParentRef>,
    #[serde(default)]
    pub shared_link: Option<BoxSharedLink>,
    #[serde(default)]
    pub permissions: Option<BoxItemPermissions>,
    #[serde(default)]
    pub allowed_shared_link_access_levels: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_invitee_roles: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_u64")]
    pub etag: Option<String>,
}

impl BoxItemShareMetadata {
    /// Parses `allowed_shared_link_access_levels` into known [`SharedLinkAccess`] values,
    /// returning `None` when the API omitted the field (e.g. on file responses where policy lives
    /// on the parent folder) and `Some(vec![])` when the API explicitly returned an empty list.
    pub fn parsed_allowed_access_levels(&self) -> Option<Vec<SharedLinkAccess>> {
        let raw_list = self.allowed_shared_link_access_levels.as_ref()?;
        let mut parsed = Vec::with_capacity(raw_list.len());
        for raw in raw_list {
            if let Ok(lvl) = SharedLinkAccess::parse_strict(raw) {
                if !parsed.contains(&lvl) {
                    parsed.push(lvl);
                }
            }
        }
        Some(parsed)
    }

    pub fn capabilities(&self) -> BoxShareCapabilities {
        let perms = self.permissions.as_ref();
        BoxShareCapabilities {
            can_share: perms.and_then(|p| p.can_share),
            can_set_share_access: perms.and_then(|p| p.can_set_share_access),
            can_invite_collaborator: perms.and_then(|p| p.can_invite_collaborator),
            allowed_shared_link_access_levels: self.parsed_allowed_access_levels(),
            allowed_invitee_roles: self.allowed_invitee_roles.clone(),
        }
    }
}

/// Cached per-root / per-folder Box sharing capabilities probed asynchronously on mount/connect.
///
/// Reused across link-sharing actions and future collaborator-invitation dialogs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxShareCapabilities {
    #[serde(default)]
    pub can_share: Option<bool>,
    #[serde(default)]
    pub can_set_share_access: Option<bool>,
    #[serde(default)]
    pub can_invite_collaborator: Option<bool>,
    /// `None` if unknown/omitted by Box API; `Some(vec![])` if link sharing is explicitly disallowed.
    #[serde(default)]
    pub allowed_shared_link_access_levels: Option<Vec<SharedLinkAccess>>,
    /// Folder invitee roles permitted by the tenant/folder (saved for future collaborator dialogs).
    #[serde(default)]
    pub allowed_invitee_roles: Option<Vec<String>>,
}

impl BoxShareCapabilities {
    /// Returns the effective allowed access levels, falling back to `fallback` when `self` omitted
    /// `allowed_shared_link_access_levels` (common on Box file responses).
    pub fn effective_allowed_access_levels<'a>(
        &'a self,
        fallback: Option<&'a BoxShareCapabilities>,
    ) -> Option<&'a [SharedLinkAccess]> {
        self.allowed_shared_link_access_levels
            .as_deref()
            .or_else(|| fallback.and_then(|fb| fb.allowed_shared_link_access_levels.as_deref()))
    }
}

/// Derives the Box web application base URL (`https://app.box.com`, `https://app.box-gov.com`,
/// or a custom enterprise domain) from a configured API base URL.
pub fn box_web_base_url_from_api_base(api_base_url: &str) -> String {
    let trimmed = api_base_url.trim().trim_end_matches('/');
    let Ok(parsed) = Url::parse(trimmed) else {
        return "https://app.box.com".to_string();
    };
    let Some(host) = parsed.host_str() else {
        return "https://app.box.com".to_string();
    };
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower == "127.0.0.1"
        || host_lower == "::1"
        || host_lower == "[::1]"
    {
        return "https://app.box.com".to_string();
    }
    let scheme = parsed.scheme();
    let port_suffix = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();

    if host_lower == "api.box.com" {
        return format!("{scheme}://app.box.com{port_suffix}");
    }
    if host_lower == "api.box-gov.com" {
        return format!("{scheme}://app.box-gov.com{port_suffix}");
    }
    if let Some(rest) = host_lower.strip_prefix("api.") {
        if !rest.is_empty() {
            return format!("{scheme}://app.{rest}{port_suffix}");
        }
    }
    format!("{scheme}://{host}{port_suffix}")
}

/// Derives the Box web application base URL from a full [`BoxCloudEndpoints`] set.
pub fn box_web_base_url(endpoints: &BoxCloudEndpoints) -> String {
    let norm = endpoints.normalized();
    let from_api = box_web_base_url_from_api_base(&norm.api_base_url);
    if from_api != "https://app.box.com" {
        return from_api;
    }
    if let Ok(auth_url) = Url::parse(&norm.authorize_url) {
        if let Some(host) = auth_url.host_str() {
            let h = host.to_ascii_lowercase();
            if h == "account.box-gov.com" || h.ends_with(".box-gov.com") {
                return "https://app.box-gov.com".to_string();
            }
        }
    }
    from_api
}

/// Constructs the canonical Box web URL for a file (`.../file/{id}`) or folder (`.../folder/{id}`),
/// supporting Standard Box, Box GovCloud, and custom enterprise domains.
pub fn box_web_item_url(endpoints: &BoxCloudEndpoints, is_dir: bool, box_item_id: &str) -> String {
    let base = box_web_base_url(endpoints);
    format_box_web_item_url(&base, is_dir, box_item_id)
}

/// Variant of [`box_web_item_url`] deriving the web domain directly from `api_base_url`.
pub fn box_web_item_url_from_api_base(
    api_base_url: &str,
    is_dir: bool,
    box_item_id: &str,
) -> String {
    let base = box_web_base_url_from_api_base(api_base_url);
    format_box_web_item_url(&base, is_dir, box_item_id)
}

fn format_box_web_item_url(web_base: &str, is_dir: bool, box_item_id: &str) -> String {
    let kind = if is_dir { "folder" } else { "file" };
    let clean_id = box_item_id.trim();
    format!("{}/{kind}/{clean_id}", web_base.trim_end_matches('/'))
}

/// Per-item resolved Box shared-link summary returned over IPC and CLI `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBoxLinkItem {
    #[serde(default)]
    pub local_path: Option<String>,
    pub box_id: String,
    pub name: String,
    pub is_dir: bool,
    pub url: String,
    pub access: SharedLinkAccess,
    pub created_new: bool,
    #[serde(default)]
    pub stepped_down_from: Option<SharedLinkAccess>,
    #[serde(default)]
    pub is_password_enabled: bool,
    #[serde(default)]
    pub uploaded_before_share: bool,
    #[serde(default)]
    pub background_upload_files: usize,
}

/// Per-item resolved Box web URL returned by `ResolveBoxWebUrls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBoxWebItem {
    pub local_path: String,
    pub box_id: String,
    pub name: String,
    pub is_dir: bool,
    pub web_url: String,
    #[serde(default)]
    pub uploaded_before_share: bool,
}

/// Builds a clear, plain-English `(title, body)` notification for one or more copied Box links.
pub fn format_copied_links_notification(
    items: &[ResolvedBoxLinkItem],
    clipboard_copied: bool,
    truncated_from: Option<usize>,
) -> (String, String) {
    if items.is_empty() {
        return (
            "No Box Link Copied".to_string(),
            "No eligible synced items were found.".to_string(),
        );
    }

    if items.len() == 1 {
        let item = &items[0];
        let phrase = item.access.notification_phrase();
        let pwd_note = if item.is_password_enabled {
            " (password-protected)"
        } else {
            ""
        };
        let title = if clipboard_copied {
            let mut chars = phrase.chars();
            let cap_first = match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => phrase.to_string(),
            };
            format!("Copied {cap_first}")
        } else {
            "Box Link Ready".to_string()
        };

        let mut parts: Vec<String> = Vec::new();
        if clipboard_copied {
            if item.created_new {
                parts.push(format!(
                    "Created and copied {phrase}{pwd_note} for '{}'.",
                    item.name
                ));
            } else {
                parts.push(format!(
                    "Copied existing {phrase}{pwd_note} for '{}'.",
                    item.name
                ));
            }
        } else {
            parts.push(format!(
                "No clipboard tool found; link ({phrase}{pwd_note}) for '{}': {}",
                item.name, item.url
            ));
        }

        if let Some(requested) = item.stepped_down_from {
            parts.push(format!(
                "Your Box policy restricted '{}', so OpenBoxSync used '{}'.",
                requested.label(),
                item.access.label()
            ));
        }
        if item.background_upload_files > 0 {
            parts.push(format!(
                "Uploading {} remaining file(s) in the background.",
                item.background_upload_files
            ));
        } else if item.uploaded_before_share {
            parts.push("Uploaded latest changes to Box first.".to_string());
        }

        return (title, parts.join(" "));
    }

    let count = items.len();
    let title = if clipboard_copied {
        format!("Copied {count} Box Links")
    } else {
        format!("{count} Box Links Ready")
    };
    let mut body = if clipboard_copied {
        format!("Copied {count} Box links (one per line) to your clipboard.")
    } else {
        format!("No clipboard tool found; generated {count} Box links.")
    };
    if let Some(orig) = truncated_from {
        if orig > count {
            body.push_str(&format!(
                " Limited to the first {count} of {orig} selected items."
            ));
        }
    }
    let bg_total: usize = items.iter().map(|i| i.background_upload_files).sum();
    if bg_total > 0 {
        body.push_str(&format!(
            " Uploading {bg_total} remaining folder file(s) in the background."
        ));
    }
    (title, body)
}

/// Errors returned by [`copy_text_to_clipboard`].
#[derive(Debug, Error)]
pub enum ClipboardError {
    #[error("no clipboard tool available: {0}")]
    Unavailable(String),

    #[error("clipboard I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Successful clipboard copy result identifying which backend handled the copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardCopyResult {
    pub backend: &'static str,
}

/// Copies `text` to the host desktop clipboard without linking any GUI, Qt, GTK, X11, or Wayland
/// libraries into the daemon binary.
///
/// - **Linux / Unix:** Spawns sanitized host clipboard tools (`wl-copy`, `qdbus6`/`qdbus` Klipper,
///   `xclip`, `xsel`) with `stdout`/`stderr` redirected to `/dev/null` and bounded wait/detachment
///   so clipboard selection holders never hang the caller.
/// - **Windows:** Uses native Win32 `OpenClipboard` / `EmptyClipboard` / `SetClipboardData`
///   (`CF_UNICODETEXT`) via `windows-sys` with contention retries and `clip.exe` fallback.
pub fn copy_text_to_clipboard(
    text: &str,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
) -> Result<ClipboardCopyResult, ClipboardError> {
    #[cfg(unix)]
    {
        let snapshot: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().collect();
        copy_text_to_clipboard_unix_with_env(text, real_home, state_root, &snapshot)
    }
    #[cfg(windows)]
    {
        let _ = (real_home, state_root);
        copy_text_to_clipboard_windows(text)
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnixClipboardCandidate {
    WlCopy,
    Qdbus6Klipper,
    QdbusKlipper,
    Xclip,
    Xsel,
}

#[cfg(unix)]
impl UnixClipboardCandidate {
    fn backend_name(self) -> &'static str {
        match self {
            Self::WlCopy => "wl-copy",
            Self::Qdbus6Klipper => "qdbus6-klipper",
            Self::QdbusKlipper => "qdbus-klipper",
            Self::Xclip => "xclip",
            Self::Xsel => "xsel",
        }
    }
}

#[cfg(unix)]
fn select_unix_clipboard_candidates(
    has_wayland: bool,
    has_x11: bool,
    has_dbus: bool,
) -> Vec<UnixClipboardCandidate> {
    let mut out = Vec::new();
    if has_wayland {
        out.push(UnixClipboardCandidate::WlCopy);
        if has_dbus {
            out.push(UnixClipboardCandidate::Qdbus6Klipper);
            out.push(UnixClipboardCandidate::QdbusKlipper);
        }
        if has_x11 {
            out.push(UnixClipboardCandidate::Xclip);
            out.push(UnixClipboardCandidate::Xsel);
        }
    } else if has_x11 {
        out.push(UnixClipboardCandidate::Xclip);
        out.push(UnixClipboardCandidate::Xsel);
        if has_dbus {
            out.push(UnixClipboardCandidate::Qdbus6Klipper);
            out.push(UnixClipboardCandidate::QdbusKlipper);
        }
    } else if has_dbus {
        out.push(UnixClipboardCandidate::Qdbus6Klipper);
        out.push(UnixClipboardCandidate::QdbusKlipper);
    }
    out
}

#[cfg(unix)]
fn env_var_non_empty(vars: &[(std::ffi::OsString, std::ffi::OsString)], key: &str) -> bool {
    vars.iter()
        .find(|(k, _)| k == std::ffi::OsStr::new(key))
        .is_some_and(|(_, v)| !v.is_empty())
}

#[cfg(unix)]
fn env_var_value(
    vars: &[(std::ffi::OsString, std::ffi::OsString)],
    key: &str,
) -> Option<std::ffi::OsString> {
    vars.iter()
        .find(|(k, _)| k == std::ffi::OsStr::new(key))
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty())
}

#[cfg(unix)]
fn find_executable_in_path(
    bin: &str,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<std::path::PathBuf> {
    let paths = path_env?;
    for dir in std::env::split_paths(paths) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn run_unix_clipboard_candidate(
    candidate: UnixClipboardCandidate,
    text: &str,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    env_vars: &[(std::ffi::OsString, std::ffi::OsString)],
) -> Result<bool, io::Error> {
    use crate::paths::sanitize_host_command_env_from_vars;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let path_env = env_var_value(env_vars, "PATH");
    let (program_name, args, write_stdin, detach_if_still_alive): (&str, Vec<&str>, bool, bool) =
        match candidate {
            UnixClipboardCandidate::WlCopy => ("wl-copy", vec![], true, true),
            UnixClipboardCandidate::Xclip => {
                ("xclip", vec!["-selection", "clipboard", "-in"], true, true)
            }
            UnixClipboardCandidate::Xsel => ("xsel", vec!["--clipboard", "--input"], true, true),
            UnixClipboardCandidate::Qdbus6Klipper => (
                "qdbus6",
                vec![
                    "org.kde.klipper",
                    "/klipper",
                    "org.kde.klipper.klipper.setClipboardContents",
                    text,
                ],
                false,
                false,
            ),
            UnixClipboardCandidate::QdbusKlipper => (
                "qdbus",
                vec![
                    "org.kde.klipper",
                    "/klipper",
                    "org.kde.klipper.klipper.setClipboardContents",
                    text,
                ],
                false,
                false,
            ),
        };

    let Some(program_path) = find_executable_in_path(program_name, path_env.as_deref()) else {
        return Ok(false);
    };

    let mut cmd = Command::new(program_path);
    cmd.env_clear();
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    sanitize_host_command_env_from_vars(
        &mut cmd,
        env_vars.iter().map(|(k, v)| (k.clone(), v.clone())),
        real_home,
        state_root,
    );
    if real_home.path().is_dir() {
        cmd.current_dir(real_home.path());
    }
    cmd.args(args);
    // CRITICAL: stdout/stderr MUST be `/dev/null` so background clipboard selection holders
    // (`wl-copy`, `xclip`, `xsel`) never block waiting for inherited pipe EOF!
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    if write_stdin {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    if write_stdin {
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(text.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(false);
            }
            let _ = stdin.flush();
            // Explicitly close stdin so the tool receives EOF immediately.
            drop(stdin);
        }
    }

    let wait_budget = if detach_if_still_alive {
        Duration::from_millis(800)
    } else {
        Duration::from_millis(2000)
    };
    let deadline = Instant::now() + wait_budget;
    loop {
        match child.try_wait()? {
            Some(status) => return Ok(status.success()),
            None => {
                if Instant::now() >= deadline {
                    if detach_if_still_alive {
                        // A foreground clipboard holder accepted stdin and is actively serving
                        // selection requests; reap asynchronously when replaced later.
                        let _ = std::thread::Builder::new()
                            .name("obs-clip-reaper".to_string())
                            .spawn(move || {
                                let _ = child.wait();
                            });
                        return Ok(true);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(false);
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    }
}

/// Deterministic Unix clipboard helper accepting an explicit environment snapshot (used both in
/// production and in isolated unit tests).
#[cfg(unix)]
pub fn copy_text_to_clipboard_unix_with_env(
    text: &str,
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    env_vars: &[(std::ffi::OsString, std::ffi::OsString)],
) -> Result<ClipboardCopyResult, ClipboardError> {
    let has_wayland = env_var_non_empty(env_vars, "WAYLAND_DISPLAY");
    let has_x11 = env_var_non_empty(env_vars, "DISPLAY");
    let has_dbus = env_var_non_empty(env_vars, "DBUS_SESSION_BUS_ADDRESS");

    let candidates = select_unix_clipboard_candidates(has_wayland, has_x11, has_dbus);
    if candidates.is_empty() {
        return Err(ClipboardError::Unavailable(
            "no desktop display session detected (install wl-clipboard on Wayland or xclip/xsel on X11)"
                .to_string(),
        ));
    }

    let mut tried = Vec::new();
    for cand in candidates {
        tried.push(cand.backend_name());
        match run_unix_clipboard_candidate(cand, text, real_home, state_root, env_vars) {
            Ok(true) => {
                return Ok(ClipboardCopyResult {
                    backend: cand.backend_name(),
                });
            }
            Ok(false) | Err(_) => continue,
        }
    }

    Err(ClipboardError::Unavailable(format!(
        "none of [{}] succeeded; install `wl-clipboard` (Wayland) or `xclip`/`xsel` (X11)",
        tried.join(", ")
    )))
}

#[cfg(windows)]
fn copy_text_to_clipboard_windows(text: &str) -> Result<ClipboardCopyResult, ClipboardError> {
    if copy_text_win32_clipboard(text).is_ok() {
        return Ok(ClipboardCopyResult {
            backend: "win32-clipboard",
        });
    }
    copy_text_windows_clip_exe(text)?;
    Ok(ClipboardCopyResult {
        backend: "clip.exe",
    })
}

#[cfg(windows)]
fn copy_text_win32_clipboard(text: &str) -> io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };

    const CF_UNICODETEXT_U32: u32 = 13;

    let wide: Vec<u16> = OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0u16))
        .collect();
    let byte_len = wide.len().saturating_mul(std::mem::size_of::<u16>());

    let mut opened = false;
    for _ in 0..8 {
        // SAFETY: `OpenClipboard(NULL)` associates the clipboard with the current task safely.
        if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
            opened = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    if !opened {
        return Err(io::Error::last_os_error());
    }

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }
    let _guard = ClipboardGuard;

    if unsafe { EmptyClipboard() } == 0 {
        return Err(io::Error::last_os_error());
    }

    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
    if hmem.is_null() {
        return Err(io::Error::last_os_error());
    }

    let locked = unsafe { GlobalLock(hmem) };
    if locked.is_null() {
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return Err(io::Error::last_os_error());
    }

    unsafe {
        ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), locked.cast::<u8>(), byte_len);
        let _ = GlobalUnlock(hmem);
    }

    let set_res = unsafe { SetClipboardData(CF_UNICODETEXT_U32, hmem) };
    if set_res.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return Err(err);
    }

    // Ownership of `hmem` transferred to Windows upon `SetClipboardData` success.
    Ok(())
}

#[cfg(windows)]
fn copy_text_windows_clip_exe(text: &str) -> Result<(), ClipboardError> {
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let mut cmd = Command::new("clip.exe");
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| ClipboardError::Unavailable(format!("clip.exe unavailable: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(text.as_bytes())?;
        let _ = stdin.flush();
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(ClipboardError::Unavailable(format!(
            "clip.exe exited with status {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shared_link_access_parsing_and_policy_step_down_never_widens() {
        assert_eq!(
            SharedLinkAccess::parse_strict("open").unwrap(),
            SharedLinkAccess::Open
        );
        assert_eq!(
            SharedLinkAccess::parse_strict("PUBLIC").unwrap(),
            SharedLinkAccess::Open
        );
        assert_eq!(
            SharedLinkAccess::parse_strict("company").unwrap(),
            SharedLinkAccess::Company
        );
        assert_eq!(
            SharedLinkAccess::parse_strict("collaborators").unwrap(),
            SharedLinkAccess::Collaborators
        );
        assert_eq!(
            SharedLinkAccess::parse_strict("private").unwrap(),
            SharedLinkAccess::Collaborators
        );
        assert!(SharedLinkAccess::parse_strict("everyone_invalid").is_err());

        // Full policy allows user's exact preference.
        let all = [
            SharedLinkAccess::Open,
            SharedLinkAccess::Company,
            SharedLinkAccess::Collaborators,
        ];
        assert_eq!(
            select_effective_link_access(SharedLinkAccess::Open, &all),
            Some(SharedLinkAccess::Open)
        );
        assert_eq!(
            select_effective_link_access(SharedLinkAccess::Company, &all),
            Some(SharedLinkAccess::Company)
        );

        // Tenant blocks `open`: `open` steps down cleanly to `company`, then `collaborators`.
        assert_eq!(
            select_effective_link_access(
                SharedLinkAccess::Open,
                &[SharedLinkAccess::Company, SharedLinkAccess::Collaborators]
            ),
            Some(SharedLinkAccess::Company)
        );
        assert_eq!(
            select_effective_link_access(
                SharedLinkAccess::Open,
                &[SharedLinkAccess::Collaborators]
            ),
            Some(SharedLinkAccess::Collaborators)
        );

        // Never widen a stricter user preference to a broader access level.
        assert_eq!(
            select_effective_link_access(
                SharedLinkAccess::Collaborators,
                &[SharedLinkAccess::Open]
            ),
            None
        );
        assert_eq!(
            select_effective_link_access(SharedLinkAccess::Open, &[]),
            None
        );
    }

    #[test]
    fn test_box_web_item_url_supports_standard_govcloud_and_custom_domains() {
        let std_eps = BoxCloudEndpoints::standard();
        assert_eq!(
            box_web_item_url(&std_eps, false, "12345"),
            "https://app.box.com/file/12345"
        );
        assert_eq!(
            box_web_item_url(&std_eps, true, "0"),
            "https://app.box.com/folder/0"
        );

        let gov_eps = BoxCloudEndpoints::govcloud();
        assert_eq!(
            box_web_item_url(&gov_eps, false, "777"),
            "https://app.box-gov.com/file/777"
        );
        assert_eq!(
            box_web_item_url(&gov_eps, true, "888"),
            "https://app.box-gov.com/folder/888"
        );

        let custom_api = BoxCloudEndpoints {
            authorize_url: "https://account.university.box.com/api/oauth2/authorize".to_string(),
            token_url: "https://api.university.box.com/oauth2/token".to_string(),
            api_base_url: "https://api.university.box.com".to_string(),
            upload_base_url: "https://upload.university.box.com".to_string(),
        };
        assert_eq!(
            box_web_item_url(&custom_api, true, "42"),
            "https://app.university.box.com/folder/42"
        );

        assert_eq!(
            box_web_item_url_from_api_base("http://127.0.0.1:18080", false, "99"),
            "https://app.box.com/file/99"
        );
    }

    #[test]
    fn test_item_share_metadata_deserializes_file_and_folder_payloads() {
        let raw_folder = serde_json::json!({
            "type": "folder",
            "id": 456789,
            "name": "Lab Data",
            "parent": { "id": "0", "name": "All Files" },
            "shared_link": {
                "url": "https://university.box.com/s/abcdef123456",
                "access": "company",
                "effective_access": "company",
                "is_password_enabled": true
            },
            "permissions": {
                "can_share": true,
                "can_set_share_access": true,
                "can_invite_collaborator": true
            },
            "allowed_shared_link_access_levels": ["company", "collaborators", "future_unknown_level"],
            "allowed_invitee_roles": ["editor", "viewer", "co-owner"]
        });
        let meta: BoxItemShareMetadata = serde_json::from_value(raw_folder).unwrap();
        assert_eq!(meta.id, "456789");
        assert_eq!(meta.parent.as_ref().unwrap().id, "0");
        assert_eq!(
            meta.shared_link.as_ref().unwrap().effective_access_level(),
            Some(SharedLinkAccess::Company)
        );
        assert!(meta.shared_link.as_ref().unwrap().is_password_enabled);
        assert_eq!(
            meta.parsed_allowed_access_levels(),
            Some(vec![
                SharedLinkAccess::Company,
                SharedLinkAccess::Collaborators
            ])
        );
        let caps = meta.capabilities();
        assert_eq!(caps.can_share, Some(true));
        assert_eq!(
            caps.allowed_invitee_roles.as_deref(),
            Some(
                &[
                    "editor".to_string(),
                    "viewer".to_string(),
                    "co-owner".to_string()
                ][..]
            )
        );
    }

    #[test]
    fn test_format_copied_links_notification_messages() {
        let single = vec![ResolvedBoxLinkItem {
            local_path: Some("/tmp/Box/report.pdf".to_string()),
            box_id: "101".to_string(),
            name: "report.pdf".to_string(),
            is_dir: false,
            url: "https://app.box.com/s/xyz".to_string(),
            access: SharedLinkAccess::Company,
            created_new: true,
            stepped_down_from: Some(SharedLinkAccess::Open),
            is_password_enabled: false,
            uploaded_before_share: true,
            background_upload_files: 0,
        }];
        let (title, body) = format_copied_links_notification(&single, true, None);
        assert!(title.contains("Organization-only Box link"));
        assert!(body.contains("report.pdf"));
        assert!(body.contains("Organization only"));
        assert!(body.contains("Uploaded latest changes"));

        let (no_clip_title, no_clip_body) = format_copied_links_notification(&single, false, None);
        assert_eq!(no_clip_title, "Box Link Ready");
        assert!(no_clip_body.contains("https://app.box.com/s/xyz"));
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_clipboard_helper_detaches_holder_and_reports_missing_tools() {
        use std::ffi::OsString;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::time::Instant;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let real_home = RealUserHome::from_path(tmp.path());
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let captured = tmp.path().join("clipboard.txt");

        // 1. No display environment -> clean Unavailable error.
        let empty_env: Vec<(OsString, OsString)> =
            vec![(OsString::from("PATH"), bin_dir.clone().into())];
        let err = copy_text_to_clipboard_unix_with_env(
            "https://box.com/s/1",
            &real_home,
            None,
            &empty_env,
        )
        .unwrap_err();
        assert!(matches!(err, ClipboardError::Unavailable(_)));

        // 2. Wayland mock `wl-copy` that forks a long-lived background child (simulating real
        //    Wayland clipboard selection ownership) must return promptly without hanging!
        let fake_wl_copy = bin_dir.join("wl-copy");
        fs::write(
            &fake_wl_copy,
            format!(
                "#!/bin/sh\nIFS= read -r line\nprintf '%s' \"$line\" > '{}'\n(/bin/sleep 30 >/dev/null 2>&1 </dev/null &)\nexit 0\n",
                captured.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_wl_copy, fs::Permissions::from_mode(0o755)).unwrap();

        let wayland_env = vec![
            (OsString::from("PATH"), bin_dir.clone().into()),
            (
                OsString::from("WAYLAND_DISPLAY"),
                OsString::from("wayland-0"),
            ),
        ];
        let start = Instant::now();
        let res = copy_text_to_clipboard_unix_with_env(
            "https://app.box.com/s/test123",
            &real_home,
            None,
            &wayland_env,
        )
        .unwrap();
        assert_eq!(res.backend, "wl-copy");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "clipboard helper must not block on background selection holder"
        );
        assert_eq!(
            fs::read_to_string(&captured).unwrap(),
            "https://app.box.com/s/test123"
        );

        // 3. Missing tools on X11 -> clean Unavailable error naming tried backends.
        let empty_bin = tmp.path().join("empty-bin");
        fs::create_dir_all(&empty_bin).unwrap();
        let x11_env = vec![
            (OsString::from("PATH"), empty_bin.into()),
            (OsString::from("DISPLAY"), OsString::from(":0")),
        ];
        let err =
            copy_text_to_clipboard_unix_with_env("https://box.com/s/2", &real_home, None, &x11_env)
                .unwrap_err();
        assert!(err.to_string().contains("xclip"));
    }
}
