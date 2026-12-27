//! Shared dev-only mock Box server, auth/responder stubs, and virtual-computer harness compiled
//! once for all workspace integration tests.

pub mod live_mock_box;
pub mod mock_box;
pub mod stubs;
pub mod synced_computer;

pub use mock_box::{
    MockBoxFile, MockBoxFolder, MockBoxPartPutHook, MockBoxRequestHook, MockBoxResponder,
    MockBoxSession, MockBoxState, MockBoxUploadHook,
};
pub use stubs::{
    bump_mtime_forward, deterministic_bytes, deterministic_payload, mount_idle_events_mock,
    parse_content_range_offset, parse_multipart_upload, sha1_hex, waf_403_html_response, DummyAuth,
    RangeBytesResponder, StaticAuthProvider,
};
