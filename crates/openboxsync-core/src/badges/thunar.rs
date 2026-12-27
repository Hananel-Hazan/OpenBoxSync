//! XFCE Thunar integration (`~/.config/Thunar/uca.xml` custom actions + event-driven GIO
//! `metadata::emblems` sync and clean uninstall).

#[cfg(any(not(windows), test))]
use super::build_shell_cli_prefix;
#[cfg(any(not(windows), test))]
use super::gtk_fm::shared_helper_py_path;
#[cfg(any(not(windows), test))]
use super::icons::{
    ICON_APP, ICON_COPY_LINK, ICON_KEEP_OFFLINE, ICON_ONLINE_ONLY, ICON_OPEN_WEB, ICON_REFRESH,
    ICON_UNSYNC,
};
#[cfg(any(not(windows), test))]
use crate::desktop_args::{shell_quote_arg, xml_escape};
#[cfg(not(windows))]
use crate::paths::sanitize_host_command_env;
#[cfg(any(not(windows), test))]
use crate::paths::{AppPaths, RealUserHome};
#[cfg(any(not(windows), test))]
use std::path::Path;
#[cfg(not(windows))]
use std::path::PathBuf;
#[cfg(not(windows))]
use std::process::Stdio;

#[cfg(not(windows))]
pub(crate) fn thunar_uca_path(real_home: &RealUserHome) -> PathBuf {
    real_home.path().join(".config/Thunar/uca.xml")
}

#[cfg(any(not(windows), test))]
fn escape_thunar_percent_literals(s: &str) -> String {
    s.replace('%', "%%")
}

#[cfg(any(not(windows), test))]
fn build_thunar_sh_command(inner_script: &str, field_code: &str) -> String {
    let escaped_script = escape_thunar_percent_literals(inner_script);
    let sh_arg = shell_quote_arg(&escaped_script);
    xml_escape(&format!("/bin/sh -c {sh_arg} sh {field_code}"))
}

#[cfg(any(not(windows), test))]
pub(crate) fn render_thunar_action_blocks(
    exec_path: &Path,
    app_paths: &AppPaths,
    real_home: &RealUserHome,
) -> String {
    let cli = build_shell_cli_prefix(exec_path, app_paths, real_home);
    let helper_q = shell_quote_arg(&shared_helper_py_path(real_home).to_string_lossy());
    let sock_q = shell_quote_arg(&app_paths.socket_path().to_string_lossy());

    let copy_link_cmd = build_thunar_sh_command(
        &format!(
            "{cli} share-link --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let open_web_cmd = build_thunar_sh_command(
        &format!(
            "{cli} open-web --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let keep_cmd = build_thunar_sh_command(
        &format!(
            "{cli} pin --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let unpin_cmd = build_thunar_sh_command(
        &format!(
            "{cli} unpin --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let unsync_cmd = build_thunar_sh_command(
        &format!(
            "{cli} unsync --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let cloud_here_cmd =
        build_thunar_sh_command(&format!("exec {cli} --ui --cloud-here -- \"$@\""), "%f");
    let refresh_cmd = build_thunar_sh_command(
        &format!(
            "{cli} refresh --notify -- \"$@\"; rc=$?; python3 {helper_q} --socket {sock_q} --apply-gio-emblems \"$@\" >/dev/null 2>&1 || true; exit $rc"
        ),
        "%F",
    );
    let folders_ui_cmd =
        build_thunar_sh_command(&format!("exec {cli} --ui --folders -- \"$@\""), "%f");

    let all_types = "\t<directories/>\n\
         \t<audio-files/>\n\
         \t<image-files/>\n\
         \t<other-files/>\n\
         \t<text-files/>\n\
         \t<video-files/>\n";

    format!(
        "<action>\n\
         \t<icon>{ICON_COPY_LINK}</icon>\n\
         \t<name>Copy Box Link</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-copy-box-link</unique-id>\n\
         \t<command>{copy_link_cmd}</command>\n\
         \t<description>Copy (or create) the Box shared link for the selected item(s), uploading unsynced edits first</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>{ICON_OPEN_WEB}</icon>\n\
         \t<name>Open on Box Website</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-open-on-box-web</unique-id>\n\
         \t<command>{open_web_cmd}</command>\n\
         \t<description>Open the selected synced item(s) directly in your web browser on Box</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>{ICON_KEEP_OFFLINE}</icon>\n\
         \t<name>Keep on This PC (Offline)</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-keep-offline</unique-id>\n\
         \t<command>{keep_cmd}</command>\n\
         \t<description>Download and keep full local copy on this PC</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>{ICON_ONLINE_ONLY}</icon>\n\
         \t<name>Keep Online-Only (0 B Here)</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-make-online-only</unique-id>\n\
         \t<command>{unpin_cmd}</command>\n\
         \t<description>Free local disk space while keeping item visible on demand at 0 B</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>{ICON_UNSYNC}</icon>\n\
         \t<name>Unsync from This PC (Keep on Box)</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-unsync-from-pc</unique-id>\n\
         \t<command>{unsync_cmd}</command>\n\
         \t<description>Remove clean local copy from this PC and exclude locally while keeping safe on Box</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>{ICON_APP}</icon>\n\
         \t<name>Show Unsynced Box Folders Here...</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-show-unsynced-here</unique-id>\n\
         \t<command>{cloud_here_cmd}</command>\n\
         \t<description>Browse Box cloud folders at this location that are not currently synced to this PC</description>\n\
         \t<range>1</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>{ICON_REFRESH}</icon>\n\
         \t<name>Refresh from Box</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-refresh-from-box</unique-id>\n\
         \t<command>{refresh_cmd}</command>\n\
         \t<description>Refresh only the selected folder or item against Box and update status emblems</description>\n\
         \t<range>*</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n\
         <action>\n\
         \t<icon>{ICON_APP}</icon>\n\
         \t<name>Open OpenBoxSync Folders &amp; Cache...</name>\n\
         \t<submenu>OpenBoxSync</submenu>\n\
         \t<unique-id>openboxsync-open-folders-ui</unique-id>\n\
         \t<command>{folders_ui_cmd}</command>\n\
         \t<description>Open My Folders focused on the selected folder</description>\n\
         \t<range>1</range>\n\
         \t<patterns>*</patterns>\n\
         {all_types}</action>\n"
    )
}

/// Removes all `<action>...</action>` elements whose `<unique-id>` starts with `openboxsync-`
/// from a Thunar `uca.xml` document, preserving all user-authored `<action>` elements intact.
pub fn strip_openboxsync_thunar_actions(xml: &str) -> (String, usize) {
    let mut out = String::with_capacity(xml.len());
    let mut cursor = 0usize;
    let mut removed = 0usize;

    while let Some(rel_start) = xml[cursor..].find("<action>") {
        let start = cursor + rel_start;
        let Some(rel_end) = xml[start..].find("</action>") else {
            break;
        };
        let end = start + rel_end + "</action>".len();
        let block = &xml[start..end];
        let is_managed = block.contains("<unique-id>openboxsync-");

        if is_managed {
            // Trim trailing horizontal whitespace just before `<action>` on its line, plus one trailing newline.
            let prefix = &xml[cursor..start];
            let trimmed_prefix = prefix.trim_end_matches([' ', '\t']);
            out.push_str(trimmed_prefix);
            let mut next_cursor = end;
            if xml[next_cursor..].starts_with("\r\n") {
                next_cursor += 2;
            } else if xml[next_cursor..].starts_with('\n') {
                next_cursor += 1;
            }
            cursor = next_cursor;
            removed += 1;
        } else {
            out.push_str(&xml[cursor..end]);
            cursor = end;
        }
    }
    out.push_str(&xml[cursor..]);
    (out, removed)
}

/// Injects (or idempotently replaces) OpenBoxSync's `<action>` blocks inside a Thunar `uca.xml` document.
pub fn upsert_openboxsync_thunar_actions(existing_xml: Option<&str>, blocks: &str) -> String {
    match existing_xml {
        Some(raw) if raw.contains("</actions>") => {
            let (cleaned, _) = strip_openboxsync_thunar_actions(raw);
            if let Some(close_idx) = cleaned.rfind("</actions>") {
                let mut merged = String::with_capacity(cleaned.len() + blocks.len() + 2);
                merged.push_str(&cleaned[..close_idx]);
                if !merged.ends_with('\n') {
                    merged.push('\n');
                }
                merged.push_str(blocks);
                merged.push_str(&cleaned[close_idx..]);
                return merged;
            }
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n{blocks}</actions>\n")
        }
        _ => format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n{blocks}</actions>\n"),
    }
}

/// Best-effort event-driven GIO `metadata::emblems` refresh for changed paths on XFCE Thunar.
/// Runs on a background thread with sanitized host env; never polls and consumes 0% idle CPU.
#[cfg(target_os = "linux")]
pub(crate) fn spawn_thunar_gio_emblems_sync(
    real_home: &RealUserHome,
    state_root: Option<&Path>,
    socket_path: &str,
    changed_paths: &[PathBuf],
) {
    let helper = shared_helper_py_path(real_home);
    if !helper.is_file() || changed_paths.is_empty() || socket_path.trim().is_empty() {
        return;
    }
    let mut targets: Vec<PathBuf> = Vec::new();
    for p in changed_paths.iter().take(32) {
        if p.exists() && !targets.contains(p) {
            targets.push(p.clone());
        }
        if let Some(parent) = p.parent() {
            let pb = parent.to_path_buf();
            if pb.exists() && !targets.contains(&pb) {
                targets.push(pb);
            }
        }
    }
    if targets.is_empty() {
        return;
    }
    let rh = real_home.clone();
    let sr = state_root.map(Path::to_path_buf);
    let sock = socket_path.to_string();
    let _ = std::thread::Builder::new()
        .name("obs-thunar-gio".to_string())
        .spawn(move || {
            let mut cmd = std::process::Command::new("python3");
            sanitize_host_command_env(&mut cmd, &rh, sr.as_deref());
            cmd.arg(&helper)
                .arg("--socket")
                .arg(&sock)
                .arg("--apply-gio-emblems")
                .args(&targets)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let _ = cmd.status();
        });
}

/// Best-effort clears OpenBoxSync's `emblem-openboxsync-*` GIO emblems on known synced roots
/// during `badges uninstall` while preserving all user-set emblems (such as `emblem-favorite`).
#[cfg(not(windows))]
pub(crate) fn clear_thunar_gio_emblems_for_roots(
    real_home: &RealUserHome,
    state_root: &Path,
    root_paths: &[PathBuf],
) {
    let helper = shared_helper_py_path(real_home);
    if !helper.is_file() || root_paths.is_empty() {
        return;
    }
    let existing: Vec<&PathBuf> = root_paths.iter().filter(|p| p.exists()).take(32).collect();
    if existing.is_empty() {
        return;
    }
    let mut cmd = std::process::Command::new("python3");
    sanitize_host_command_env(&mut cmd, real_home, Some(state_root));
    cmd.arg(&helper)
        .arg("--clear-gio-emblems")
        .arg("--recursive")
        .args(existing)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = cmd.status();
}
