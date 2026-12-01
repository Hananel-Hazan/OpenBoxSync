# Security Policy

[← Back to README](README.md) · [Architecture](ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md)

> **Unofficial — not affiliated with Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** of any kind under `AGPL-3.0-or-later` (see [`LICENSE`](LICENSE)).

---

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.4.x` | Yes       |
| `0.3.x` | Yes       |
| `< 0.3` | No        |

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities in public GitHub issues, discussions, or pull requests.**

Instead, report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

- Open a private advisory at: <https://github.com/Hananel-Hazan/OpenBoxSync/security/advisories/new>

When reporting, please include:

1. Affected OpenBoxSync version / commit SHA and Linux distribution / desktop environment.
2. Clear reproduction steps or proof-of-concept (with **all Box OAuth client secrets, access tokens, and refresh tokens redacted**).
3. Impact assessment (e.g., credential exposure, path traversal, privilege/permission boundary bypass, or unintended data deletion).

We aim to acknowledge reports promptly, validate the issue, and coordinate a fix + regression test prior to public disclosure.

---

## Security & Isolation Design Boundaries

OpenBoxSync enforces the following local security boundaries (treat any bypass of these invariants as a security bug):

- **Strict State Permissions:** State directories (`auth/`, `logs/`, `tmp/`, `hydration-cache/`) are created `0700`, and sensitive files (`oauth_client.json`, `oauth2_tokens.json`, `auth_mode.json`, `state.sqlite`, `openboxsync.log`, and `run.sock`) are created `0600` on Unix.
- **Secret Redaction:** `Debug` implementations and HTTP error formatters redact `client_secret`, `access_token`, `refresh_token`, and `Bearer` headers.
- **OAuth 2.0 Loopback Hardening:** Loopback callbacks bind strictly to `127.0.0.1`, enforce cryptographic CSRF `state` verification, cap HTTP callback request size, and close the listener immediately on completion, cancellation, or timeout.
- **Host Subprocess Isolation:** External host utilities (`xdg-open`, `kdialog`, `zenity`, `fusermount3`) have `HOME` restored to `/etc/passwd` (`getpwuid_r`) and AppImage overrides stripped so user browsers and host tools never run inside `.AppImage.home`.
- **Online-Only FUSE & Opt-In Badges Boundaries:** Hydration caches cannot overlap sync roots, `run.sock` IPC stays `0600` per-user, and host file-manager integrations are strictly opt-in and cleanly removable.
- **Deletion Safety:** Sync roots verify `/etc/machine-id`, mount presence (`/proc/self/mountinfo`), `.openboxsync-root` / `.boxsync-root` UUID markers, and the `> 50` local deletion circuit breaker before propagating deletes to Box Cloud Trash.
