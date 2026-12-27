pub mod adopt;
pub mod alerts;
pub mod archive;
pub mod auth;
pub mod badges;
pub mod badges_windows;
pub mod box_api;
pub mod db;
pub mod desktop_args;
pub mod diagnostics;
pub mod disk_health;
pub mod hydration;
pub mod ignore;
pub mod ipc;
pub mod logging;
pub mod offline_ops;
pub mod pacing;
pub mod paths;
pub mod platform;
pub mod queue;
pub mod recipe;
pub mod reconciler;
pub mod restore;
pub mod safe_namemap;
pub mod service;
pub mod sharing;
pub mod split_backup;
pub mod startup;
pub mod transfers;
pub mod updater;
pub mod virtual_fs;

pub const APP_NAME: &str = "OpenBoxSync";
pub const APP_VERSION: &str = env!("OPENBOXSYNC_APP_VERSION");
pub const UNOFFICIAL_NOTICE: &str =
    "Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty (AGPL-3.0-or-later).";

/// Truncates `s` to at most `max_bytes` on a valid UTF-8 char boundary, appending `"..."` if truncated.
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_utf8_preserves_multibyte_char_boundaries() {
        assert_eq!(truncate_utf8("hello", 10), "hello");
        assert_eq!(truncate_utf8("hello", 5), "hello");
        assert_eq!(truncate_utf8("hello world", 5), "hello...");

        // Multi-byte UTF-8: Hebrew (2 bytes each) and emoji (4 bytes)
        let s = "שלום🚀world";
        assert_eq!(truncate_utf8(s, 3), "ש...");
        assert_eq!(truncate_utf8(s, 4), "של...");
        assert_eq!(truncate_utf8(s, 9), "שלום...");
        assert_eq!(truncate_utf8(s, 12), "שלום🚀...");

        // "café" is 5 bytes ('é' is 2 bytes at indices 3..5). Truncating at 4 must back off to 3.
        assert_eq!(truncate_utf8("café!", 4), "caf...");
        // "🦀rust" has a 4-byte emoji at indices 0..4. Truncating at 2 backs off to 0.
        assert_eq!(truncate_utf8("🦀rust", 2), "...");
    }
}
