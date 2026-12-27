use reqwest::header::HeaderMap;
use url::Url;

pub fn sanitize_url_for_diagnostics(url: &Url) -> String {
    // Strip query parameters (such as realtime channel tokens or signed S3/CDN download params)
    // and fragment tokens; also redact capability paths on Box download CDNs (`public.boxcloud.com/d/...`).
    let host = url.host_str().unwrap_or("box");
    let host_lc = host.to_ascii_lowercase();
    let path = url.path();
    let is_signed_download_host = host_lc.ends_with(".boxcloud.com")
        || host_lc == "boxcloud.com"
        || host_lc.contains("amazonaws.com")
        || host_lc.contains("cloudflarestorage.com");
    let safe_path = if is_signed_download_host
        || path.starts_with("/d/")
        || path.contains("/d/")
        || path.contains("/shared_files/")
        || path.contains("/public/")
    {
        "/[redacted-download-path]"
    } else {
        path
    };
    crate::truncate_utf8(&format!("{}://{host}{safe_path}", url.scheme()), 160)
}

pub(super) fn parse_box_request_id(headers: &HeaderMap, token: &str) -> Option<String> {
    for key in ["box-request-id", "x-box-request-id"] {
        if let Some(val) = headers.get(key).and_then(|v| v.to_str().ok()) {
            let cleaned: String = redact_token(val, token)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let trimmed = cleaned.trim();
            if !trimmed.is_empty() {
                return Some(crate::truncate_utf8(trimmed, 128));
            }
        }
    }
    None
}

/// Formats a `reqwest::Error` (and up to 8 nested `source()` causes) while redacting OAuth Bearer
/// tokens, query-string channel/signature secrets, and Box CDN download capability paths (`/d/...`).
pub fn sanitize_reqwest_error(err: &reqwest::Error, token: &str) -> String {
    format_reqwest_error(err, token)
}

pub(super) fn format_reqwest_error(err: &reqwest::Error, token: &str) -> String {
    use std::error::Error as StdError;

    let mut parts = vec![err.to_string()];
    let mut current: Option<&(dyn StdError + 'static)> = err.source();
    for _ in 0..8 {
        let Some(src) = current else {
            break;
        };
        let text = src.to_string();
        if !text.trim().is_empty() && parts.last().is_none_or(|prev| prev != &text) {
            parts.push(text);
        }
        current = src.source();
    }
    redact_urls_and_tokens(&parts.join(": "), token)
}

pub(crate) fn redact_urls_and_tokens(input: &str, token: &str) -> String {
    let token_clean = redact_token(input, token);
    let mut out = String::with_capacity(token_clean.len());
    let mut rest = token_clean.as_str();

    while let Some(pos) = rest
        .find("https://")
        .into_iter()
        .chain(rest.find("http://"))
        .min()
    {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let mut end = after.len();
        for (idx, ch) in after.char_indices() {
            if ch.is_whitespace() || matches!(ch, '"' | '\'' | '>' | ']' | ',') {
                end = idx;
                break;
            }
            if ch == ')' {
                // `reqwest::Error` formats `for url (https://...)` with a closing `)`.
                end = idx;
                break;
            }
        }
        let raw_url = &after[..end];
        let sanitized = match Url::parse(raw_url) {
            Ok(parsed) => sanitize_url_for_diagnostics(&parsed),
            Err(_) => raw_url
                .split(['?', '#'])
                .next()
                .unwrap_or("[redacted-url]")
                .to_string(),
        };
        out.push_str(&sanitized);
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

pub(super) fn redact_token(input: &str, token: &str) -> String {
    if token.is_empty() {
        return input.to_string();
    }
    input.replace(token, "[REDACTED]")
}
