//! Privacy-safe diagnostic bundle exporter (`openboxsync diagnostics export <ZIP>`).
//!
//! Packages scrubbed rotating logs, `DaemonStatus` / offline store summary, OS/mount/version info,
//! SQLite `PRAGMA quick_check` & bounded row counts, alert health, and optional path-free
//! performance counters into an atomically written standard `.zip` archive.
//!
//! Strictly scrubs all OAuth/CCG/JWT tokens, SMTP/API passwords, signed download URLs, email
//! addresses, OS user home paths, sync-root directory paths, and private filenames.

use crate::alerts::{
    load_alert_email_config, redact_sensitive_text, AlertEmailConfig, AlertTransportConfig,
};
use crate::archive::write_zip_file_atomic;
use crate::box_api::BoxApiTelemetrySnapshot;
use crate::db::{format_utc, SqliteDiagnosticStats, StateStore, SyncMode, SyncRoot};
use crate::ipc::{DaemonStatus, QueueMetricsDto, TransferSettingsDto};
use crate::paths::{AppPaths, RealUserHome};
use crate::startup::{effective_sync_root_path, probe_fuse_available};
use chrono::Utc;
use ring::digest as ring_digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Schema version of `manifest.json` inside exported diagnostic bundles.
pub const DIAGNOSTIC_BUNDLE_VERSION: u32 = 1;

/// Maximum raw tail bytes read from each rotating log file before scrubbing.
const MAX_LOG_FILE_READ_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundleOptions {
    /// When `true`, includes `perf_telemetry.json` containing strictly path-free queue, cache,
    /// and sync-root count metrics.
    pub include_perf: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundleReport {
    pub output_path: String,
    pub bytes_written: u64,
    pub included_files: Vec<String>,
    pub include_perf: bool,
    pub generated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct DiagnosticRedactionContext {
    /// `(raw_root_path, "<SYNC_ROOT_N>")` sorted longest-first so nested roots match first.
    pub sync_roots: Vec<(String, String)>,
    /// `(raw_root_name, "Root #N")` sorted longest-first for scrubbing disk roles in alerts/logs.
    pub sync_root_names: Vec<(String, String)>,
    pub state_root_variants: Vec<String>,
    pub user_home_variants: Vec<String>,
    pub known_emails: Vec<String>,
    pub known_secrets: Vec<String>,
}

impl DiagnosticRedactionContext {
    pub fn build(
        paths: &AppPaths,
        roots: &[SyncRoot],
        alert_cfg: Option<&AlertEmailConfig>,
    ) -> Self {
        let mut ctx = Self::default();

        // Sync roots (longest-first, both OS-native and forward-slash forms) and root names.
        let mut root_pairs: Vec<(String, String)> = Vec::new();
        let mut root_names: Vec<(String, String)> = Vec::new();
        for (idx, root) in roots.iter().enumerate() {
            let tag = format!("<SYNC_ROOT_{}>", idx + 1);
            let trimmed_name = root.name.trim();
            if !trimmed_name.is_empty() {
                root_names.push((trimmed_name.to_string(), format!("Root #{}", idx + 1)));
            }
            let eff = effective_sync_root_path(root);
            for raw in [
                eff.display().to_string(),
                root.local_path.clone(),
                root.local_override_path.clone().unwrap_or_default(),
            ] {
                let trimmed = raw.trim().trim_end_matches(['/', '\\']).to_string();
                if trimmed.len() >= 3 {
                    root_pairs.push((trimmed.clone(), tag.clone()));
                    let fwd = trimmed.replace('\\', "/");
                    if fwd != trimmed {
                        root_pairs.push((fwd, tag.clone()));
                    }
                }
            }
        }
        root_pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        root_pairs.dedup_by(|a, b| a.0 == b.0);
        ctx.sync_roots = root_pairs;
        root_names.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        root_names.dedup_by(|a, b| a.0 == b.0);
        ctx.sync_root_names = root_names;

        // State root path variants.
        let sr = paths
            .root()
            .display()
            .to_string()
            .trim_end_matches(['/', '\\'])
            .to_string();
        if sr.len() >= 3 {
            ctx.state_root_variants.push(sr.clone());
            let fwd = sr.replace('\\', "/");
            if fwd != sr {
                ctx.state_root_variants.push(fwd);
            }
        }

        // Real OS user home path variants.
        if let Ok(rh) = RealUserHome::resolve() {
            let h = rh
                .path()
                .display()
                .to_string()
                .trim_end_matches(['/', '\\'])
                .to_string();
            if h.len() >= 3 {
                ctx.user_home_variants.push(h.clone());
                let fwd = h.replace('\\', "/");
                if fwd != h {
                    ctx.user_home_variants.push(fwd);
                }
            }
        }

        if let Some(cfg) = alert_cfg {
            for r in &cfg.recipients {
                let t = r.trim();
                if !t.is_empty() {
                    ctx.known_emails.push(t.to_string());
                }
            }
            if !cfg.from_address.trim().is_empty() {
                ctx.known_emails.push(cfg.from_address.trim().to_string());
            }
            match &cfg.transport {
                AlertTransportConfig::Smtp(smtp) => {
                    if let Some(u) = smtp.username.as_deref().map(str::trim) {
                        if !u.is_empty() {
                            ctx.known_emails.push(u.to_string());
                        }
                    }
                    if let Some(p) = smtp.password.as_deref() {
                        if p.len() >= 6 {
                            ctx.known_secrets.push(p.to_string());
                        }
                    }
                }
                AlertTransportConfig::HttpApi(http) => {
                    if let Some(k) = http.api_key.as_deref() {
                        if k.len() >= 6 {
                            ctx.known_secrets.push(k.to_string());
                        }
                    }
                }
                AlertTransportConfig::Sendmail(_) => {}
            }
        }

        ctx.known_emails.sort_by_key(|b| std::cmp::Reverse(b.len()));
        ctx.known_emails.dedup();
        ctx
    }
}

/// Applies layered privacy & secret redaction to arbitrary diagnostic text or log lines:
/// - OAuth/CCG/JWT tokens, API keys, passwords, and signed download URLs (`redact_sensitive_text`),
/// - explicit known secrets/emails,
/// - sync-root paths + any trailing private filename/subpath segments (`<SYNC_ROOT_N>/[REDACTED_PATH]`),
/// - structured key-value filename/path fields (`rel_path=`, `local_path=`, `filename=`, etc.),
/// - JSON credential fields (`"access_token"`, `"password"`, `"client_secret"`, etc.),
/// - state root (`<STATE_ROOT>`) and OS user home (`<USER_HOME>`),
/// - any remaining email addresses (`[REDACTED_EMAIL]`).
pub fn scrub_diagnostic_text(raw: &str, ctx: &DiagnosticRedactionContext) -> String {
    let mut s = redact_sensitive_text(raw);

    for secret in &ctx.known_secrets {
        if secret.len() >= 6 && s.contains(secret.as_str()) {
            s = s.replace(secret.as_str(), "[REDACTED_SECRET]");
        }
    }

    for email in &ctx.known_emails {
        if !email.is_empty() && s.contains(email.as_str()) {
            s = s.replace(email.as_str(), "[REDACTED_EMAIL]");
        }
    }

    // Scrub signed URLs or Box download/upload URLs with query strings or long tokens.
    s = scrub_signed_urls(&s);

    // Scrub JSON-formatted secret fields even if spaced differently.
    s = scrub_json_secret_fields(&s);

    // Replace sync-root paths AND any immediately following subpath/filename segment so private
    // filenames inside user sync folders never appear in logs or error strings.
    for (root_path, placeholder) in &ctx.sync_roots {
        s = replace_root_path_and_subpath(&s, root_path, placeholder);
    }

    // Scrub structured path/filename fields emitted by tracing/logging (`rel_path=...`, etc.).
    s = scrub_structured_path_fields(&s);

    // Scrub `Synced: <root_name> (<submount_rel>)` disk-role strings across alerts, status, and logs.
    s = scrub_disk_role_strings(&s, ctx);

    // Replace state root and real OS user home prefixes.
    for sr in &ctx.state_root_variants {
        if s.contains(sr.as_str()) {
            s = s.replace(sr.as_str(), "<STATE_ROOT>");
        }
    }
    for home in &ctx.user_home_variants {
        if s.contains(home.as_str()) {
            s = s.replace(home.as_str(), "<USER_HOME>");
        }
    }

    // Final generic email sweep.
    scrub_generic_emails(&s)
}

fn is_path_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b'"'
            | b'\''
            | b','
            | b';'
            | b')'
            | b']'
            | b'}'
            | b'>'
            | b'`'
    )
}

fn replace_root_path_and_subpath(input: &str, root_path: &str, placeholder: &str) -> String {
    if root_path.is_empty() || !input.contains(root_path) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(root_path) {
        out.push_str(&rest[..idx]);
        let open_quote = out
            .as_bytes()
            .last()
            .copied()
            .filter(|&b| b == b'"' || b == b'\'');
        let after = &rest[idx + root_path.len()..];
        if after.starts_with('/') || after.starts_with('\\') {
            // Consume the entire trailing subpath/filename up to delimiter (or matching quote
            // so space-containing filenames inside quotes are fully redacted).
            let bytes = after.as_bytes();
            let mut end = 1usize;
            if let Some(q) = open_quote {
                while end < bytes.len()
                    && bytes[end] != q
                    && bytes[end] != b'\r'
                    && bytes[end] != b'\n'
                {
                    end += 1;
                }
            } else {
                while end < bytes.len() && !is_path_delim(bytes[end]) {
                    end += 1;
                }
            }
            out.push_str(placeholder);
            out.push_str("/[REDACTED_PATH]");
            rest = &after[end..];
        } else {
            out.push_str(placeholder);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn scrub_signed_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = [rest.find("https://"), rest.find("http://")]
        .into_iter()
        .flatten()
        .min()
    {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let end = after.bytes().position(is_path_delim).unwrap_or(after.len());
        let url = &after[..end];
        let lower = url.to_ascii_lowercase();
        let is_sensitive = url.contains('?')
            || lower.contains("boxcloud.com")
            || lower.contains("upload.box.com")
            || lower.contains("oauth2/token")
            || lower.contains("signature")
            || lower.contains("token");
        if is_sensitive {
            // Preserve scheme + host only for troubleshooting connectivity without leaking tokens/paths.
            if let Some(scheme_end) = url.find("://") {
                let host_start = scheme_end + 3;
                let host_end = url[host_start..]
                    .find('/')
                    .map(|p| host_start + p)
                    .unwrap_or(url.len());
                out.push_str(&url[..host_end]);
                out.push_str("/[REDACTED_URL]");
            } else {
                out.push_str("[REDACTED_URL]");
            }
        } else {
            out.push_str(url);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn scrub_json_secret_fields(input: &str) -> String {
    let mut s = input.to_string();
    for key in [
        "\"access_token\"",
        "\"refresh_token\"",
        "\"client_secret\"",
        "\"private_key\"",
        "\"passphrase\"",
        "\"password\"",
        "\"smtp_password\"",
        "\"api_key\"",
        "\"authorization\"",
    ] {
        if !s.to_ascii_lowercase().contains(key) {
            continue;
        }
        let mut out = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        let lower = s.to_ascii_lowercase();
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find(key) {
            let start = cursor + rel;
            let after_key = start + key.len();
            out.push_str(&s[cursor..after_key]);
            let mut i = after_key;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b':') {
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                out.push_str("\"[REDACTED]\"");
                cursor = i;
            } else {
                cursor = i;
            }
        }
        out.push_str(&s[cursor..]);
        s = out;
    }
    s
}

fn scrub_structured_path_fields(input: &str) -> String {
    let mut s = input.to_string();
    for field in [
        "rel_path=",
        "local_path=",
        "target_path=",
        "file_path=",
        "filename=",
        "remote_name=",
        "box_name=",
    ] {
        if !s.contains(field) {
            continue;
        }
        let mut out = String::with_capacity(s.len());
        let mut rest = s.as_str();
        while let Some(idx) = rest.find(field) {
            out.push_str(&rest[..idx + field.len()]);
            let val = &rest[idx + field.len()..];
            if let Some(after_quote) = val.strip_prefix('"') {
                let mut i = 0usize;
                let vb = after_quote.as_bytes();
                while i < vb.len() {
                    if vb[i] == b'\\' && i + 1 < vb.len() {
                        i += 2;
                        continue;
                    }
                    if vb[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                out.push_str("\"[REDACTED_PATH]\"");
                rest = &after_quote[i..];
            } else {
                let end = val.bytes().position(is_path_delim).unwrap_or(val.len());
                out.push_str("[REDACTED_PATH]");
                rest = &val[end..];
            }
        }
        out.push_str(rest);
        s = out;
    }
    s
}

fn scrub_disk_role_strings(input: &str, ctx: &DiagnosticRedactionContext) -> String {
    const PREFIX: &str = "Synced: ";
    if !input.contains(PREFIX) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(PREFIX) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + PREFIX.len()..];

        // Keep already-anonymized `Synced: Root #N` / `Synced: Root` tokens idempotent.
        if let Some(after_root) = after.strip_prefix("Root") {
            let mut end = "Root".len();
            if let Some(after_hash) = after_root.strip_prefix(" #") {
                let digits = after_hash
                    .bytes()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                if digits > 0 {
                    end += 2 + digits;
                }
            }
            if after[end..].starts_with(" (submount)") {
                end += " (submount)".len();
            }
            let next_byte = after.as_bytes().get(end).copied();
            if next_byte.is_none()
                || matches!(next_byte, Some(b',' | b')' | b'"' | b'\'' | b'\n' | b'\r'))
            {
                out.push_str(PREFIX);
                out.push_str(&after[..end]);
                rest = &after[end..];
                continue;
            }
        }

        // First try matching a known configured sync root name (sorted longest-first).
        let mut matched_known: Option<(usize, &str)> = None;
        for (raw_name, anon_label) in &ctx.sync_root_names {
            if let Some(tail) = after.strip_prefix(raw_name.as_str()) {
                let valid_boundary = tail.is_empty()
                    || tail.starts_with(" (")
                    || tail.starts_with(',')
                    || tail.starts_with(')')
                    || tail.starts_with('"')
                    || tail.starts_with('\'')
                    || tail.starts_with('\n')
                    || tail.starts_with('\r');
                if valid_boundary {
                    matched_known = Some((raw_name.len(), anon_label.as_str()));
                    break;
                }
            }
        }

        if let Some((name_len, anon_label)) = matched_known {
            out.push_str(PREFIX);
            out.push_str(anon_label);
            let tail = &after[name_len..];
            if let Some(sub_tail) = tail.strip_prefix(" (") {
                // Consume balanced `(<submount_rel>)`.
                let mut depth = 1usize;
                let mut consumed = 0usize;
                for (off, ch) in sub_tail.char_indices() {
                    if ch == '\n' || ch == '\r' || ch == '"' || ch == '\'' {
                        break;
                    }
                    consumed = off + ch.len_utf8();
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
                if depth == 0 {
                    out.push_str(" (submount)");
                    rest = &sub_tail[consumed..];
                } else {
                    rest = tail;
                }
            } else {
                rest = tail;
            }
            continue;
        }

        // Fallback for removed/historical root names: scan until delimiter at paren depth 0.
        let mut depth = 0usize;
        let mut saw_submount = false;
        let mut end = 0usize;
        for (off, ch) in after.char_indices() {
            if depth == 0 && matches!(ch, ',' | ')' | '"' | '\'' | '\n' | '\r') {
                break;
            }
            if ch == '(' {
                if depth == 0 && off > 0 && after[..off].ends_with(' ') {
                    saw_submount = true;
                }
                depth += 1;
            } else if ch == ')' {
                depth = depth.saturating_sub(1);
            }
            end = off + ch.len_utf8();
        }
        out.push_str(PREFIX);
        if saw_submount {
            out.push_str("Root (submount)");
        } else {
            out.push_str("Root");
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn is_email_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn scrub_generic_emails(input: &str) -> String {
    if !input.contains('@') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'@' {
            let mut local_start = i;
            while local_start > last_copied && is_email_char(bytes[local_start - 1]) {
                local_start -= 1;
            }
            let mut domain_end = i + 1;
            while domain_end < bytes.len() && is_email_char(bytes[domain_end]) {
                domain_end += 1;
            }
            let local = &input[local_start..i];
            let domain = &input[i + 1..domain_end];
            let looks_like_email = !local.is_empty()
                && domain.len() >= 3
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.');
            if looks_like_email {
                out.push_str(&input[last_copied..local_start]);
                out.push_str("[REDACTED_EMAIL]");
                last_copied = domain_end;
                i = domain_end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[last_copied..]);
    out
}

fn read_scrubbed_log_tail(path: &Path, ctx: &DiagnosticRedactionContext) -> Option<Vec<u8>> {
    let raw_bytes = fs::read(path).ok()?;
    let slice = if raw_bytes.len() > MAX_LOG_FILE_READ_BYTES {
        let start = raw_bytes.len() - MAX_LOG_FILE_READ_BYTES;
        // Advance to next newline to avoid splitting a UTF-8 line mid-character.
        let nl = raw_bytes[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| start + p + 1)
            .unwrap_or(start);
        &raw_bytes[nl..]
    } else {
        &raw_bytes[..]
    };
    let text = String::from_utf8_lossy(slice);
    let mut scrubbed = String::with_capacity(text.len());
    for line in text.lines() {
        scrubbed.push_str(&scrub_diagnostic_text(line, ctx));
        scrubbed.push('\n');
    }
    Some(scrubbed.into_bytes())
}

#[derive(Debug, Serialize)]
struct DiagnosticManifest {
    bundle_version: u32,
    generated_at: String,
    app_version: String,
    include_perf: bool,
    included_files: Vec<String>,
    redactions_applied: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DiagnosticSystemInfo {
    app_version: String,
    os: String,
    arch: String,
    portable_mode: bool,
    fuse_available: bool,
    machine_fingerprint_prefix: String,
    os_release_pretty: Option<String>,
}

#[derive(Debug, Serialize)]
struct ScrubbedRootStatus {
    root_id: i64,
    anonymized_label: String,
    sync_mode: SyncMode,
    enabled: bool,
    watched_by_inotify: bool,
    tracked_items: i64,
    excluded_rule_count: usize,
    last_full_scan_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct ScrubbedDaemonStatus {
    live_daemon_attached: bool,
    phase: String,
    auth_configured: bool,
    auth_health: String,
    paused: bool,
    system_mode: bool,
    headless_mode: bool,
    uptime_secs: Option<u64>,
    pending_conflicts: usize,
    rejected_uploads_count: usize,
    open_alert_incidents: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_upload_size_bytes: Option<u64>,
    last_sync_at: Option<String>,
    last_error_scrubbed: Option<String>,
    warnings_scrubbed: Vec<String>,
    roots: Vec<ScrubbedRootStatus>,
}

#[derive(Debug, Serialize)]
struct ScrubbedAlertIncident {
    kind: String,
    severity: String,
    status: String,
    sync_root_id: Option<i64>,
    occurrence_count: i64,
    first_opened_at: String,
    last_seen_at: String,
    retry_count: i64,
    summary_scrubbed: String,
    last_delivery_error_scrubbed: Option<String>,
}

#[derive(Debug, Serialize)]
struct ScrubbedAlertDelivery {
    sent_at: String,
    kind: String,
    transport: String,
    recipient_count: usize,
    succeeded: bool,
    error_kind: Option<String>,
    error_message_scrubbed: Option<String>,
}

#[derive(Debug, Serialize)]
struct DiagnosticAlertHealth {
    configured: bool,
    enabled: bool,
    verified: bool,
    transport_kind: Option<String>,
    recipient_count: usize,
    reminder_interval_secs: Option<u64>,
    open_incidents: Vec<ScrubbedAlertIncident>,
    recent_deliveries: Vec<ScrubbedAlertDelivery>,
}

#[derive(Debug, Serialize)]
struct DiagnosticPerfTelemetry {
    path_free_only: bool,
    uptime_secs: Option<u64>,
    process_rss_bytes: Option<u64>,
    queue_metrics: Option<QueueMetricsDto>,
    transfer_settings: Option<TransferSettingsDto>,
    api_telemetry: Option<BoxApiTelemetrySnapshot>,
    hydration_max_cache_bytes: u64,
    hydration_idle_evict_secs: u64,
    sqlite_table_counts: BTreeMap<String, i64>,
    rejected_uploads_by_reason: BTreeMap<String, usize>,
    per_root_counts: Vec<ScrubbedRootPerfRow>,
}

#[derive(Debug, Serialize)]
struct ScrubbedRootPerfRow {
    root_id: i64,
    sync_mode: SyncMode,
    enabled: bool,
    tracked_items: i64,
    last_full_scan_at: Option<String>,
}

fn read_linux_os_pretty_name() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let content = fs::read_to_string("/etc/os-release").ok()?;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return Some(rest.trim().trim_matches('"').to_string());
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn read_process_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb.saturating_mul(1024));
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn push_json_entry<T: Serialize>(
    entries: &mut Vec<(String, Vec<u8>)>,
    included: &mut Vec<String>,
    name: &str,
    val: &T,
) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    entries.push((name.to_string(), bytes));
    included.push(name.to_string());
    Ok(())
}

/// Exports a privacy-safe diagnostic `.zip` bundle to `output_zip_path` atomically.
///
/// Works both when the daemon is live (pass `live_status = Some(&status)`) and offline
/// (`live_status = None`, reading directly from `StateStore` and rotating logs).
pub fn export_diagnostic_bundle_zip(
    paths: &AppPaths,
    store: &StateStore,
    live_status: Option<&DaemonStatus>,
    output_zip_path: &Path,
    options: &DiagnosticBundleOptions,
) -> io::Result<DiagnosticBundleReport> {
    let generated_at = format_utc(Utc::now());
    let roots = store.list_sync_roots().unwrap_or_default();
    let alert_cfg = load_alert_email_config(paths).ok().flatten();
    let ctx = DiagnosticRedactionContext::build(paths, &roots, alert_cfg.as_ref());

    let machine_hash = {
        let mid = store
            .get_meta("machine_id")
            .ok()
            .flatten()
            .unwrap_or_else(|| "unknown".to_string());
        let digest =
            hex::encode(ring_digest::digest(&ring_digest::SHA256, mid.as_bytes()).as_ref());
        digest[..12].to_string()
    };

    let portable_mode = paths
        .root()
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.ends_with(".home"));

    let system_info = DiagnosticSystemInfo {
        app_version: crate::APP_VERSION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        portable_mode,
        fuse_available: probe_fuse_available(),
        machine_fingerprint_prefix: machine_hash,
        os_release_pretty: read_linux_os_pretty_name(),
    };

    let sqlite_stats: SqliteDiagnosticStats = store
        .collect_sqlite_diagnostic_stats(paths)
        .unwrap_or_else(|_| SqliteDiagnosticStats {
            quick_check_ok: false,
            quick_check_summary: "unavailable".to_string(),
            journal_mode: "unknown".to_string(),
            auto_vacuum: 0,
            page_count: 0,
            page_size: 0,
            freelist_count: 0,
            db_file_bytes: 0,
            wal_file_bytes: 0,
            shm_file_bytes: 0,
            table_counts: BTreeMap::new(),
        });

    let scrubbed_status = build_scrubbed_daemon_status(store, &roots, live_status, &ctx);
    let alert_health = build_alert_health(store, alert_cfg.as_ref(), &ctx);
    let mut scrubbed_disk_health = store
        .build_disk_health_snapshot(Utc::now())
        .unwrap_or_default();
    for disk in &mut scrubbed_disk_health.disks {
        disk.display_name = scrub_diagnostic_text(&disk.display_name, &ctx);
        disk.summary = scrub_diagnostic_text(&disk.summary, &ctx);
        disk.slowness_detail = disk
            .slowness_detail
            .as_deref()
            .map(|s| scrub_diagnostic_text(s, &ctx));
        for role in &mut disk.roles {
            *role = scrub_diagnostic_text(role, &ctx);
        }
        for reason in &mut disk.reasons {
            reason.message = scrub_diagnostic_text(&reason.message, &ctx);
        }
    }

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut included_files: Vec<String> = Vec::new();

    push_json_entry(
        &mut entries,
        &mut included_files,
        "system_info.json",
        &system_info,
    )?;
    push_json_entry(
        &mut entries,
        &mut included_files,
        "daemon_status.json",
        &scrubbed_status,
    )?;
    push_json_entry(
        &mut entries,
        &mut included_files,
        "sqlite_stats.json",
        &sqlite_stats,
    )?;
    push_json_entry(
        &mut entries,
        &mut included_files,
        "alert_health.json",
        &alert_health,
    )?;
    push_json_entry(
        &mut entries,
        &mut included_files,
        "disk_health.json",
        &scrubbed_disk_health,
    )?;

    if options.include_perf {
        let hyd_cfg = store.load_hydration_settings(paths).ok();
        let rejected_by_reason = store.count_rejected_uploads_by_reason().unwrap_or_default();
        let per_root_counts: Vec<ScrubbedRootPerfRow> = roots
            .iter()
            .map(|r| ScrubbedRootPerfRow {
                root_id: r.id,
                sync_mode: r.sync_mode,
                enabled: r.enabled,
                tracked_items: store.count_tracked_items_for_root(r.id).unwrap_or(0),
                last_full_scan_at: r.last_full_scan_at.clone(),
            })
            .collect();
        let perf = DiagnosticPerfTelemetry {
            path_free_only: true,
            uptime_secs: live_status.map(|s| s.uptime_secs),
            process_rss_bytes: read_process_rss_bytes(),
            queue_metrics: live_status.map(|s| s.queue.clone()),
            transfer_settings: live_status
                .and_then(|s| s.transfer_settings.clone())
                .or_else(|| {
                    store.transfer_runtime_settings().ok().map(|t| {
                        TransferSettingsDto::from_runtime_with_env(
                            &t,
                            crate::pacing::SystemPacingEnvironment::default(),
                        )
                    })
                }),
            api_telemetry: live_status.and_then(|s| s.api_telemetry),
            hydration_max_cache_bytes: hyd_cfg.as_ref().map_or(0, |h| h.max_cache_bytes),
            hydration_idle_evict_secs: hyd_cfg.as_ref().map_or(0, |h| h.idle_evict_secs),
            sqlite_table_counts: sqlite_stats.table_counts.clone(),
            rejected_uploads_by_reason: rejected_by_reason,
            per_root_counts,
        };
        push_json_entry(
            &mut entries,
            &mut included_files,
            "perf_telemetry.json",
            &perf,
        )?;
    }

    // Scrubbed rotating logs (if present on disk).
    for (zip_name, disk_path) in [
        ("logs/openboxsync.log", paths.log_file_path()),
        ("logs/openboxsync.log.1", paths.log_backup_path()),
    ] {
        if let Some(scrubbed_bytes) = read_scrubbed_log_tail(&disk_path, &ctx) {
            entries.push((zip_name.to_string(), scrubbed_bytes));
            included_files.push(zip_name.to_string());
        }
    }

    // Add manifest.json first in the archive listing.
    let mut final_included = Vec::with_capacity(included_files.len() + 1);
    final_included.push("manifest.json".to_string());
    final_included.extend(included_files);
    let manifest = DiagnosticManifest {
        bundle_version: DIAGNOSTIC_BUNDLE_VERSION,
        generated_at: generated_at.clone(),
        app_version: crate::APP_VERSION.to_string(),
        include_perf: options.include_perf,
        included_files: final_included.clone(),
        redactions_applied: vec![
            "oauth_ccg_jwt_tokens".to_string(),
            "smtp_and_api_credentials".to_string(),
            "signed_download_urls".to_string(),
            "email_addresses".to_string(),
            "os_user_home_and_state_root_paths".to_string(),
            "sync_root_paths_and_private_filenames".to_string(),
            "disk_serial_numbers_hashed".to_string(),
        ],
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    entries.insert(0, ("manifest.json".to_string(), manifest_bytes));

    let entry_refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let bytes_written = write_zip_file_atomic(output_zip_path, &entry_refs)?;
    let out_str = PathBuf::from(output_zip_path).display().to_string();

    Ok(DiagnosticBundleReport {
        output_path: out_str,
        bytes_written,
        included_files: final_included,
        include_perf: options.include_perf,
        generated_at,
    })
}

fn build_scrubbed_daemon_status(
    store: &StateStore,
    roots: &[SyncRoot],
    live_status: Option<&DaemonStatus>,
    ctx: &DiagnosticRedactionContext,
) -> ScrubbedDaemonStatus {
    if let Some(st) = live_status {
        let scrubbed_roots = st
            .roots
            .iter()
            .map(|r| ScrubbedRootStatus {
                root_id: r.id,
                anonymized_label: format!("root_{}", r.id),
                sync_mode: r.sync_mode,
                enabled: r.enabled,
                watched_by_inotify: r.watched_by_inotify,
                tracked_items: r.tracked_items,
                excluded_rule_count: r.excluded_rel_paths.len() + r.excluded_box_ids.len(),
                last_full_scan_at: r.last_full_scan_at.clone(),
            })
            .collect();
        let warnings_scrubbed = st
            .warnings
            .iter()
            .map(|w| scrub_diagnostic_text(w, ctx))
            .collect();
        let open_alert_incidents = st
            .alert_email
            .as_ref()
            .map(|a| a.open_incidents_count)
            .unwrap_or_else(|| {
                store
                    .count_open_alert_incidents(Utc::now())
                    .map_or(0, |c| c.0)
            });
        return ScrubbedDaemonStatus {
            live_daemon_attached: true,
            phase: format!("{:?}", st.phase),
            auth_configured: st.auth_configured,
            auth_health: format!("{:?}", st.auth_health),
            paused: st.paused,
            system_mode: st.system_mode,
            headless_mode: st.headless_mode,
            uptime_secs: Some(st.uptime_secs),
            pending_conflicts: st.pending_conflicts,
            rejected_uploads_count: st.rejected_uploads_count,
            open_alert_incidents,
            max_upload_size_bytes: st.max_upload_size_bytes,
            last_sync_at: st.last_sync_at.clone(),
            last_error_scrubbed: st
                .last_error
                .as_deref()
                .map(|e| scrub_diagnostic_text(e, ctx)),
            warnings_scrubbed,
            roots: scrubbed_roots,
        };
    }

    let scrubbed_roots = roots
        .iter()
        .map(|r| ScrubbedRootStatus {
            root_id: r.id,
            anonymized_label: format!("root_{}", r.id),
            sync_mode: r.sync_mode,
            enabled: r.enabled,
            watched_by_inotify: false,
            tracked_items: store.count_tracked_items_for_root(r.id).unwrap_or(0),
            excluded_rule_count: store.list_exclusion_rules(r.id).map_or(0, |v| v.len()),
            last_full_scan_at: r.last_full_scan_at.clone(),
        })
        .collect();
    let (open_alerts, _) = store
        .count_open_alert_incidents(Utc::now())
        .unwrap_or((0, 0));
    ScrubbedDaemonStatus {
        live_daemon_attached: false,
        phase: "offline_snapshot".to_string(),
        auth_configured: false,
        auth_health: "unknown".to_string(),
        paused: false,
        system_mode: false,
        headless_mode: false,
        uptime_secs: None,
        pending_conflicts: store
            .count_tracked_items_by_state(crate::db::SyncState::ConflictPendingUser)
            .unwrap_or(0)
            .max(0) as usize,
        rejected_uploads_count: store.count_rejected_uploads().unwrap_or(0).max(0) as usize,
        open_alert_incidents: open_alerts,
        max_upload_size_bytes: crate::box_api::load_cached_user_account_limits(store)
            .and_then(|l| l.max_upload_size_bytes),
        last_sync_at: store.load_persisted_last_sync_at().ok().flatten(),
        last_error_scrubbed: None,
        warnings_scrubbed: Vec::new(),
        roots: scrubbed_roots,
    }
}

fn build_alert_health(
    store: &StateStore,
    alert_cfg: Option<&AlertEmailConfig>,
    ctx: &DiagnosticRedactionContext,
) -> DiagnosticAlertHealth {
    let open_incidents = store
        .list_open_alert_incidents()
        .unwrap_or_default()
        .into_iter()
        .map(|inc| ScrubbedAlertIncident {
            kind: inc.kind.as_str().to_string(),
            severity: inc.severity.as_str().to_string(),
            status: inc.status.as_str().to_string(),
            sync_root_id: inc.sync_root_id,
            occurrence_count: inc.occurrence_count,
            first_opened_at: inc.first_opened_at,
            last_seen_at: inc.last_seen_at,
            retry_count: inc.retry_count,
            summary_scrubbed: scrub_diagnostic_text(&inc.summary, ctx),
            last_delivery_error_scrubbed: inc
                .last_delivery_error
                .as_deref()
                .map(|e| scrub_diagnostic_text(e, ctx)),
        })
        .collect();

    let recent_deliveries = store
        .list_recent_alert_deliveries(20)
        .unwrap_or_default()
        .into_iter()
        .map(|rec| ScrubbedAlertDelivery {
            sent_at: rec.sent_at,
            kind: rec.kind,
            transport: rec.transport,
            recipient_count: rec
                .recipients
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .count(),
            succeeded: rec.succeeded,
            error_kind: rec.error_kind,
            error_message_scrubbed: rec
                .error_message
                .as_deref()
                .map(|e| scrub_diagnostic_text(e, ctx)),
        })
        .collect();

    DiagnosticAlertHealth {
        configured: alert_cfg.is_some(),
        enabled: alert_cfg.is_some_and(|c| c.enabled),
        verified: alert_cfg.is_some_and(|c| c.verified),
        transport_kind: alert_cfg.map(|c| c.transport.kind_str().to_string()),
        recipient_count: alert_cfg.map_or(0, |c| c.recipients.len()),
        reminder_interval_secs: alert_cfg.map(|c| c.reminder_interval_secs),
        open_incidents,
        recent_deliveries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_diagnostic_text_strips_secrets_urls_emails_and_private_paths() {
        let ctx = DiagnosticRedactionContext {
            sync_roots: vec![(
                "/home/alice/Box/Taxes".to_string(),
                "<SYNC_ROOT_1>".to_string(),
            )],
            sync_root_names: vec![("Taxes".to_string(), "Root #1".to_string())],
            state_root_variants: vec!["/home/alice/.local/share/openboxsync".to_string()],
            user_home_variants: vec!["/home/alice".to_string()],
            known_emails: vec!["alice@example.org".to_string()],
            known_secrets: vec!["SuperSecretSmtpPass99!".to_string()],
        };

        let raw = concat!(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig ",
            "\"access_token\": \"tok_live_1234567890\" ",
            "smtp_pass=SuperSecretSmtpPass99! ",
            "recipient=alice@example.org cc=bob.smith@corp.net ",
            "url=https://dl.boxcloud.com/d/1/secret-download-token?access_token=abc&sig=xyz ",
            "failed uploading /home/alice/Box/Taxes/2026/W2_Confidential.pdf ",
            "rel_path=\"Payroll/Salaries_2026.xlsx\" ",
            "db=/home/alice/.local/share/openboxsync/state.db"
        );

        let cleaned = scrub_diagnostic_text(raw, &ctx);
        for forbidden in [
            "eyJhbGciOiJIUzI1NiJ9",
            "tok_live_1234567890",
            "SuperSecretSmtpPass99!",
            "alice@example.org",
            "bob.smith@corp.net",
            "secret-download-token",
            "W2_Confidential.pdf",
            "Salaries_2026.xlsx",
            "/home/alice",
        ] {
            assert!(
                !cleaned.contains(forbidden),
                "scrubbed output leaked `{forbidden}`:\n{cleaned}"
            );
        }
        assert!(cleaned.contains("<SYNC_ROOT_1>/[REDACTED_PATH]"));
        assert!(cleaned.contains("<STATE_ROOT>/state.db"));
        assert!(cleaned.contains("[REDACTED_EMAIL]"));
        assert!(cleaned.contains("https://dl.boxcloud.com/[REDACTED_URL]"));
    }

    #[test]
    fn test_scrub_diagnostic_text_redacts_http_before_https_and_quoted_paths_with_spaces() {
        let ctx = DiagnosticRedactionContext {
            sync_roots: vec![(
                "/home/alice/Box/Taxes".to_string(),
                "<SYNC_ROOT_1>".to_string(),
            )],
            sync_root_names: vec![("Taxes".to_string(), "Root #1".to_string())],
            state_root_variants: Vec::new(),
            user_home_variants: vec!["/home/alice".to_string()],
            known_emails: Vec::new(),
            known_secrets: Vec::new(),
        };

        let raw = concat!(
            "redirect from http://upload.box.com/api/2.0/files/content?token=SECRET_HTTP ",
            "to https://dl.boxcloud.com/d/1/file?sig=SECRET_HTTPS ",
            "path1=\"/home/alice/Box/Taxes/2026 Personal Folder/My Secret Return.pdf\" ",
            "path2='/home/alice/Box/Taxes/Q4 Payroll/Executive Bonus Plan.xlsx'"
        );
        let cleaned = scrub_diagnostic_text(raw, &ctx);
        for forbidden in [
            "SECRET_HTTP",
            "SECRET_HTTPS",
            "Personal Folder",
            "Secret Return.pdf",
            "Q4 Payroll",
            "Executive Bonus Plan.xlsx",
        ] {
            assert!(
                !cleaned.contains(forbidden),
                "scrubbed diagnostics leaked `{forbidden}`:\n{cleaned}"
            );
        }
        assert!(cleaned.contains("http://upload.box.com/[REDACTED_URL]"));
        assert!(cleaned.contains("https://dl.boxcloud.com/[REDACTED_URL]"));
        assert!(cleaned.contains("path1=\"<SYNC_ROOT_1>/[REDACTED_PATH]\""));
        assert!(cleaned.contains("path2='<SYNC_ROOT_1>/[REDACTED_PATH]'"));
    }
}
