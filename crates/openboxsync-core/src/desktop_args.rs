//! Shared FreeDesktop `.desktop` escaping, shell/XML quoting, and CLI target-path / `file://` URI
//! normalization used across KDE Service Menus, XFCE Thunar `uca.xml`, Autostart, Application Menu
//! shortcuts, system tray launches, and CLI commands.

use crate::paths::RealUserHome;
use std::path::{Path, PathBuf};

/// Quotes and double-escapes a single argument for a FreeDesktop `.desktop` `Exec=` line so it
/// round-trips cleanly through both INI `GKeyFile` string unescaping (`\\` -> `\`) and the
/// Desktop Entry command-line / field-code parser (`%%` -> `%`, `\"` -> `"`, `\$` -> `$`,
/// `` \` `` -> `` ` ``, `\\` -> `\`).
pub fn desktop_quote_exec_arg(raw: &str) -> String {
    let needs_quotes = raw.is_empty()
        || raw.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '>'
                        | '<'
                        | '~'
                        | '|'
                        | '&'
                        | ';'
                        | '$'
                        | '*'
                        | '?'
                        | '#'
                        | '('
                        | ')'
                        | '`'
                        | '='
                        | '%'
                )
        });
    if !needs_quotes {
        return raw.to_string();
    }

    let mut out = String::with_capacity(raw.len() + 8);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\\\\\"),
            '"' => out.push_str("\\\\\""),
            '$' => out.push_str("\\\\$"),
            '`' => out.push_str("\\\\`"),
            '%' => out.push_str("%%"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Formats an executable path for the leading program slot of a FreeDesktop `.desktop` `Exec=`
/// line.
///
/// GLib's `Gio.DesktopAppInfo::new_from_keyfile` runs `g_find_program_in_path` on the first
/// token *before* expanding `%%` field codes. When `exec_path` itself contains a literal `%`,
/// prefixing `/usr/bin/env ` ensures `DesktopAppInfo` validates `/usr/bin/env` while expanding
/// `%%` -> `%` cleanly on the executable path argument at launch time.
pub fn desktop_format_exec_program(exec_path: &Path) -> String {
    let raw = exec_path.to_string_lossy();
    let quoted = desktop_quote_exec_arg(&raw);
    if raw.contains('%') {
        format!("/usr/bin/env {quoted}")
    } else {
        quoted
    }
}

/// Escapes a value for a FreeDesktop `.desktop` `string` / `iconstring` key (such as `Icon=`)
/// per the Desktop Entry INI specification (`\` -> `\\`, control whitespace, leading space -> `\s`).
pub fn escape_desktop_keyfile_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for (idx, ch) in raw.chars().enumerate() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' ' if idx == 0 => out.push_str("\\s"),
            c => out.push(c),
        }
    }
    out
}

/// Single-quotes an argument for POSIX `/bin/sh -c` command strings.
pub fn shell_quote_arg(raw: &str) -> String {
    if !raw.is_empty()
        && raw.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '+' | '@')
        })
    {
        return raw.to_string();
    }
    format!("'{}'", raw.replace('\'', "'\\''"))
}

/// Escapes XML text / attribute characters (`&`, `<`, `>`, `"`, `'`).
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Expands a leading `~` or `~/...` against `real_home` (falling back to `RealUserHome::resolve()`
/// when `real_home` is `None`). Leaves all other paths untouched.
pub fn expand_tilde_path(path: &Path, real_home: Option<&RealUserHome>) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw == "~" {
        if let Some(rh) = real_home {
            return rh.path().to_path_buf();
        }
        if let Ok(rh) = RealUserHome::resolve() {
            return rh.path().to_path_buf();
        }
        return path.to_path_buf();
    }
    #[cfg(windows)]
    let tilde_rest = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"));
    #[cfg(not(windows))]
    let tilde_rest = raw.strip_prefix("~/");

    if let Some(rest) = tilde_rest {
        if let Some(rh) = real_home {
            return rh.path().join(rest);
        }
        if let Ok(rh) = RealUserHome::resolve() {
            return rh.path().join(rest);
        }
    }
    path.to_path_buf()
}

/// Decodes a CLI target argument that may be either a literal local filesystem path (preserving
/// leading `-`, trailing spaces, `#`, and literal `%` intact) or a `file://` URI passed by a
/// desktop file manager (`%u` / `%U`).
///
/// Rejects non-local `file://<remote-host>/...` URIs with an error message rather than misrouting
/// them to a local relative path.
pub fn decode_cli_path_or_file_uri(
    raw: &str,
    real_home: Option<&RealUserHome>,
) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("target path cannot be empty".to_string());
    }

    if let Some(after_scheme) = strip_ascii_case_prefix(raw, "file://") {
        let encoded_path = if after_scheme.starts_with('/') {
            after_scheme
        } else if strip_ascii_case_prefix(after_scheme, "localhost/").is_some() {
            // Re-include leading `/` from `/...`
            &after_scheme["localhost".len()..]
        } else {
            let host = after_scheme
                .split('/')
                .next()
                .unwrap_or(after_scheme)
                .trim();
            return Err(format!(
                "unsupported non-local file URI host '{host}' in '{raw}'"
            ));
        };

        let decoded_bytes = percent_decode_bytes(encoded_path)?;
        if decoded_bytes.contains(&0) {
            return Err("decoded file URI contains an embedded NUL byte".to_string());
        }

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            return Ok(PathBuf::from(OsStr::from_bytes(&decoded_bytes)));
        }

        #[cfg(windows)]
        {
            let mut utf8 = String::from_utf8(decoded_bytes)
                .map_err(|e| format!("file URI is not valid UTF-8: {e}"))?;
            // `file:///C:/Users/...` -> `C:/Users/...`
            let bytes = utf8.as_bytes();
            if bytes.len() >= 3
                && bytes[0] == b'/'
                && bytes[1].is_ascii_alphabetic()
                && bytes[2] == b':'
            {
                utf8.remove(0);
            }
            return Ok(PathBuf::from(utf8.replace('/', "\\")));
        }

        #[cfg(not(any(unix, windows)))]
        {
            let utf8 = String::from_utf8(decoded_bytes)
                .map_err(|e| format!("file URI is not valid UTF-8: {e}"))?;
            return Ok(PathBuf::from(utf8));
        }
    }

    Ok(expand_tilde_path(Path::new(raw), real_home))
}

fn strip_ascii_case_prefix<'a>(s: &'a str, prefix_lower: &str) -> Option<&'a str> {
    if s.len() < prefix_lower.len() || !s.is_char_boundary(prefix_lower.len()) {
        return None;
    }
    let (head, tail) = s.split_at(prefix_lower.len());
    if head.eq_ignore_ascii_case(prefix_lower) {
        Some(tail)
    } else {
        None
    }
}

fn percent_decode_bytes(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("incomplete percent-escape in file URI '{input}'"));
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| format!("invalid hex escape in file URI '{input}'"))?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| format!("invalid hex escape in file URI '{input}'"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_desktop_quote_exec_arg_handles_simple_and_special_paths() {
        assert_eq!(
            desktop_quote_exec_arg("/opt/OpenBoxSync-x86_64.AppImage"),
            "/opt/OpenBoxSync-x86_64.AppImage"
        );
        assert_eq!(
            desktop_quote_exec_arg("/home/user/My Apps/OpenBoxSync-x86_64.AppImage"),
            "\"/home/user/My Apps/OpenBoxSync-x86_64.AppImage\""
        );
        assert_eq!(
            desktop_quote_exec_arg("/home/user/#GitRepos/100% $App \"v1\" \\bin"),
            "\"/home/user/#GitRepos/100%% \\\\$App \\\\\"v1\\\\\" \\\\\\\\bin\""
        );
        assert_eq!(
            desktop_format_exec_program(Path::new("/home/user/100%portable/OpenBoxSync.AppImage")),
            "/usr/bin/env \"/home/user/100%%portable/OpenBoxSync.AppImage\""
        );
        assert_eq!(
            escape_desktop_keyfile_string("/home/user/icon\\path/openboxsync.svg"),
            "/home/user/icon\\\\path/openboxsync.svg"
        );
    }

    #[test]
    fn test_decode_cli_path_or_file_uri_handles_local_paths_and_uris() {
        // Literal paths keep `%20`, trailing spaces, and leading dashes untouched.
        assert_eq!(
            decode_cli_path_or_file_uri("-weird-file 100%20 ", None).unwrap(),
            PathBuf::from("-weird-file 100%20 ")
        );

        #[cfg(not(windows))]
        {
            assert_eq!(
                decode_cli_path_or_file_uri(
                    "file:///home/alice/My%20Box/Report%20%231%20(100%25).pdf",
                    None
                )
                .unwrap(),
                PathBuf::from("/home/alice/My Box/Report #1 (100%).pdf")
            );
            assert_eq!(
                decode_cli_path_or_file_uri("file://localhost/tmp/Trailing%20Space%20", None)
                    .unwrap(),
                PathBuf::from("/tmp/Trailing Space ")
            );
        }

        // Non-local SMB/NFS-style file://host/share URI must be rejected cleanly.
        assert!(
            decode_cli_path_or_file_uri("file://fileserver.local/share/doc.pdf", None).is_err()
        );
    }
}
