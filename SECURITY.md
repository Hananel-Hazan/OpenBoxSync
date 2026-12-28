# Security Policy

[← Back to README](README.md) · [Architecture](ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md)

> **Unofficial — not affiliated with Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** of any kind under `AGPL-3.0-or-later` (see [`LICENSE`](LICENSE)).

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities in public GitHub issues, discussions, or pull requests.**

Instead, report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

- Open a private advisory at: <https://github.com/Hananel-Hazan/OpenBoxSync/security/advisories/new>

When reporting, please include:

1. Affected OpenBoxSync version or commit SHA and OS / desktop environment (Linux distribution or Windows version).
2. Clear reproduction steps or proof-of-concept (with **all Box OAuth client secrets, access tokens, refresh tokens, and alert-email credentials redacted**).
3. Impact assessment (for example, credential exposure, path traversal, privilege/permission boundary bypass, or unintended data deletion).

We aim to acknowledge reports promptly, validate the issue, and coordinate a fix and regression test prior to public disclosure.

---

## Supported Versions

Security fixes are applied to the `main` branch and to the latest published release (currently `0.8.x`). Older releases are not patched.

---

## Repository Integrity

OpenBoxSync handles users' cloud files and credentials, so its git history and build pipeline are part of its trust boundary. We enforce the following repository controls:

- **No history rewrites:** Force-pushes and branch deletions are blocked on protected branches.
- **Signed, reviewed changes to `main`:** Changes reach `main` through pull requests with signed commits, maintainer review covering the latest push, code-owner review for sensitive paths in [`.github/CODEOWNERS`](.github/CODEOWNERS), and passing formatting, Clippy, test, memory/leak & compatibility, speed-comparison, test-guard, policy/license-guard, AI-statement, and dependency-review checks.
- **Hardened CI:** Workflows run with read-only permissions by default, external-contributor pull requests wait for maintainer approval before CI runs, all GitHub Actions are pinned to exact commit SHAs, and workflow files are audited with `zizmor` and `actionlint`.
- **Verifiable downloads:** Every GitHub Release publishes `SHA256SUMS.txt` covering all Linux AppImages, standalone server archives, and Windows portable bundles.

---

## What We Will Never Do

OpenBoxSync does not contain, and will never contain:

- Code that runs automatically when you open the repository in an editor (no editor auto-run tasks or hidden post-install hooks).
- Maintainer-operated credential relay servers, telemetry, analytics, or bundled shared OAuth keys.
- Silent auto-installs of updates without explicit user confirmation.

If you ever find anything of that shape in this repository, treat it as a security incident and report it privately using the process above.

---

## Security & Isolation Design Boundaries

OpenBoxSync enforces the following local security boundaries (treat any bypass of these invariants as a security bug):

- **Strict State Permissions:** State directories (`auth/`, `logs/`, `tmp/`, `hydration-cache/`) and sensitive files (`oauth_client.json`, `oauth2_tokens.json`, `auth_mode.json`, `alert_email.json`, `state.sqlite`, logs, and IPC sockets/pipes) are locked to owner-only permissions (`0700`/`0600` on Linux; NTFS owner-only ACLs plus Windows DPAPI protection for secrets and per-user Named Pipe DACLs on Windows).
- **Secret Redaction:** `Debug` implementations, diagnostic bundles, `public-status.json`, Prometheus metrics, and HTTP error formatters redact `client_secret`, `access_token`, `refresh_token`, `Bearer` headers, alert-email credentials, and hardware serial numbers.
- **OAuth 2.0 Loopback Hardening:** Loopback callbacks bind strictly to `127.0.0.1`, enforce cryptographic CSRF `state` verification, cap HTTP callback request size, and close the listener immediately on completion, cancellation, or timeout.
- **Host Subprocess Isolation:** External host utilities (`xdg-open`, `kdialog`, `zenity`, `fusermount3`) have `HOME` restored to `/etc/passwd` (`getpwuid_r`) and AppImage overrides stripped so user browsers and host tools never run inside `.AppImage.home`.
- **Online-Only & Opt-In Badge Boundaries:** Hydration caches cannot overlap sync roots, IPC stays strictly per-user, and host file-manager integrations are strictly opt-in and cleanly removable.
- **Deletion & Backup Safety:** Sync roots verify machine ID, mount presence, `.openboxsync-root` / `.boxsync-root` UUID markers, and the `> 50` local deletion circuit breaker before propagating deletes to Box Cloud Trash. One-way backup roots never modify or delete local files, and system backup mode runs non-root with read-only access to home directories.
