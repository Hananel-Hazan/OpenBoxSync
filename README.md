# OpenBoxSync — Unofficial Portable Linux Client for Box

> **Disclaimer:** **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Warranty & License:** **Provided "AS IS" without warranty of any kind**, express or implied, under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [`LICENSE`](LICENSE), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`SECURITY.md`](SECURITY.md).

A lightweight, portable **Rust** `.AppImage` sync client for **Box** (supporting Personal, Enterprise, and University SSO accounts), purpose-built for Linux desktops across Wayland and X11 (KDE Plasma, GNOME, XFCE, Cinnamon, Sway, COSMIC, and more).

`OpenBoxSync` combines a ~13 MB idle-RAM headless sync daemon and native `StatusNotifierItem` system tray with an on-demand GUI helper that exits completely when closed—leaving **zero GUI/GPU driver memory** resident during background operation and **zero host footprint** outside its state directory and your chosen sync folders.

---

## Key Capabilities & Architectural Guarantees

- **Portable `.AppImage.home/` & Standard `~/.local/share/openboxsync` Modes:**
  - 100% of configuration, OAuth 2.0 / CLI credentials (`0600`), SQLite WAL database (`state.sqlite`), Unix domain IPC socket (`run.sock`, `0600`), temporary files, and rotating logs (`2 × 5 MB` max, `openboxsync.log` + `.1`) live inside `OpenBoxSync-x86_64.AppImage.home/` (`0700`) in portable mode, or `~/.local/share/openboxsync` in standard mode (`OPENBOXSYNC_HOME` and legacy `BOXSYNC_HOME` overrides supported).
  - Real OS user home paths (`~/Box` default sync directory, strictly opt-in `~/.config/autostart/openboxsync.desktop` and `~/.local/share/applications/openboxsync.desktop`, and sanitized host subprocess spawns for `xdg-open`/`kdialog`/`zenity`) are resolved directly from `/etc/passwd` (`getpwuid_r`), never blindly `$HOME`—so synced multi-gigabyte datasets and browser profiles are never written inside `.AppImage.home/`.
- **Split-Process Zero-GUI-Bloat Memory Model:**
  - **Always-on daemon (`openboxsync`):** Async `tokio` HTTP/2 engine + pure-Rust D-Bus `ksni` tray + `notify-rust` desktop notifications. Links strictly `libc`, `libm`, `libgcc_s`, `linux-vdso`, and `ld-linux` (enforced by an `ldd` build gate—zero Wayland/X11/OpenGL/Vulkan/GTK/Qt/`libdbus`/OpenSSL dependencies).
  - **Short-lived GUI (`openboxsync --ui` -> `openboxsync-ui`):** `eframe`/`egui` helper connecting over `run.sock` for the Setup Wizard, Selective Sync folder tree, conflict resolver, recovery console, and pure-`egui` fallback directory picker. Closing the window terminates `openboxsync-ui` so Linux reclaims 100% of GUI/GPU RAM immediately.
  - **Cross-Desktop Tray & Trayless GNOME Support:** Automatically probes D-Bus for `StatusNotifierWatcher`; on desktops without a system tray (such as vanilla GNOME without AppIndicator), offers a strictly opt-in `~/.local/share/applications/openboxsync.desktop` launcher shortcut (self-healed and removable identically to autostart).
- **500K+ File Selective Sync & Two Sync Modes:**
  - **Zero Unselected DB Bloat:** Unselected Box folders/files are never inserted into SQLite. Deselecting a folder verifies no dirty local edits are lost, unlinks clean local copies directly, leaves Box untouched, deletes tracking rows, and runs `PRAGMA incremental_vacuum` + `wal_checkpoint(TRUNCATE)`.
  - **`ActiveTwoWay`:** Real-time subtree-scoped `inotify` local watches (1.5s settle debounce with cross-subfolder `(dev, ino)` move safety) + delta `BoxEvent` stream reconciliation (`GET /2.0/events`).
  - **`LowFreqClone` ("Clone"):** Full two-way sync **without** `inotify` watches; applies remote Box events live and scans local disk once every 24 hours or on manual `scan` / *Sync Now*.
  - **Custom Folder Mapping & Instant Server-Side Moves:** Map individual folders (e.g., 8 GB datasets) to secondary drives via `local_override_path`. Tracks `(dev, ino)` + `(size, sha1)` so local `mv`/renames become instant Box `PUT /2.0/files/{id}` updates with zero re-upload.
- **8 GB Chunked Delta Uploads & Two-Lane Priority Queue:**
  - **Fast Lane (`< 20 MB`):** Concurrent multipart uploads (`If-Match: <etag>`) that never stall behind multi-gigabyte transfers.
  - **Heavy Lane (`>= 20 MB`):** Streaming O(1)-RAM part hashing (`SHA-1` + `SHA-512`), `POST /files/{file_id}/upload_sessions`, `POST /files/upload_sessions/{id}/plan` server-side chunk reuse (uploading **only** modified parts via `PUT` `Content-Range`), and `/commit` with `202 Accepted` polling.
  - **Resumable Downloads:** Streams to sibling `<name>.boxpart` with HTTP `Range` + `If-Range`, verifies whole-file `SHA-1`, restores remote `content_modified_at` mtime before atomic `rename()`.
- **Deletion, Conflict & Hardware Safety Guardrails:**
  - **Startup Health Validator & Legacy Marker Compatibility:** Verifies `/etc/machine-id`, `/proc/self/mountinfo` mount presence, and per-root `.openboxsync-root` UUID markers (seamlessly honoring existing legacy `.boxsync-root` markers) before enabling sync workers—entering `PausedNeedsRecovery` instead of propagating false mass deletions if a drive is unmounted or `.AppImage.home` is copied to a new PC.
  - **Mass-Delete Circuit Breaker:** Auto-pauses and alerts if `> 50` local files are deleted in a single batch. Remote Box deletes `unlink` directly on Linux (never filling `.AppImage.home/.local/share/Trash`).
  - **500 MB Conflict Split:** Files `< 500 MB` auto-save `<stem> (conflicted copy YYYY-MM-DD <host>).<ext>`; files `>= 500 MB` pause as `ConflictPendingUser` so you choose **Keep Local**, **Keep Box**, or **Keep Both** before transferring gigabytes.

---

## Quick Start (Portable AppImage Deployment)

1. **Place the AppImage and create its sibling `.AppImage.home` folder:**
   ```bash
   mkdir -p ~/Applications/OpenBoxSync
   cp dist/OpenBoxSync-x86_64.AppImage ~/Applications/OpenBoxSync/
   chmod 0755 ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage
   mkdir -m 0700 -p ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage.home
   ```
   When `OpenBoxSync-x86_64.AppImage.home/` exists next to `OpenBoxSync-x86_64.AppImage`, the AppImage runtime isolates `$HOME` to that folder while `OpenBoxSync` resolves your real `/home/<user>/Box` sync path via `/etc/passwd` (and restores real `HOME` when opening your browser or desktop folder dialog). Without `.AppImage.home/`, state defaults to `~/.local/share/openboxsync`.

2. **Launch `OpenBoxSync`:**
   ```bash
   ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage
   ```
   On first run, the daemon registers the system tray icon (when `StatusNotifierWatcher` is available) and automatically opens the **Setup Wizard** (`--ui --setup`).

---

## Box Authentication Setup (Custom OAuth 2.0 App or `@box/cli`)

`OpenBoxSync` stores credentials strictly inside `<state_root>/auth/` (`0600`) and ships zero third-party server relays:

### Option A: Native OAuth 2.0 Browser Login (Recommended — Zero External Dependencies)

Works with Personal Box accounts and Enterprise / University SSO accounts that permit user OAuth 2.0 apps:

1. Open the [Box Developer Console](https://app.box.com/developers/console) (sign in with your Box or SSO account; Personal Box accounts require 2FA enabled on the account to access the Developer Console) and click **Create Platform App** -> **Custom App**.
2. Choose **User Authentication (OAuth 2.0)** and create the app.
3. Open the **Configuration** tab:
   - **OAuth 2.0 Redirect URI:** set to `http://127.0.0.1:53682/callback`
   - **Application Scopes:** check **Read all files and folders stored in Box** and **Write all files and folders stored in Box**
   - Leave *Make API calls using the as-user header* **unchecked** (avoids requiring enterprise admin approval).
   - Click **Save Changes**.
4. Copy the **Client ID** and **Client Secret** into Step 2 of the `OpenBoxSync` Setup Wizard and click **Sign In with Box (Browser)** (or authenticate from the CLI):
   ```bash
   ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage auth-test \
     --login \
     --client-id "<YOUR_CLIENT_ID>" \
     --client-secret "<YOUR_CLIENT_SECRET>"
   ```

### Option B: Official `@box/cli` Bridge Fallback

If an enterprise locks down custom OAuth2 apps completely, authenticate with Box's first-party CLI (`box login -d`) and select `@box/cli` in the Setup Wizard (or run `auth-test --provider cli`). All REST API calls, event polling, and delta transfers still execute natively in Rust.

---

## CLI & On-Demand UI Reference

Running `OpenBoxSync-x86_64.AppImage` with no arguments starts the background daemon + `StatusNotifierItem` tray. When the daemon is running, invoke the same `.AppImage` to control it over `<state_root>/run.sock` or open individual UI tabs on demand:

```bash
# On-demand GUI windows (process exits completely on window close)
./OpenBoxSync-x86_64.AppImage --ui --setup       # First-Run / Auth Setup Wizard
./OpenBoxSync-x86_64.AppImage --ui --folders     # Selective Sync Tree, Modes & Drive Mapping
./OpenBoxSync-x86_64.AppImage --ui --conflicts   # >= 500 MB Conflict Resolver
./OpenBoxSync-x86_64.AppImage --ui --recovery    # Mount / Machine-ID / Circuit-Breaker Recovery

# Daemon IPC control commands (append --json for machine-readable output)
./OpenBoxSync-x86_64.AppImage status
./OpenBoxSync-x86_64.AppImage sync [--root-id <ID>]
./OpenBoxSync-x86_64.AppImage scan [--root-id <ID>]   # Forces immediate local scan (including LowFreqClone roots)
./OpenBoxSync-x86_64.AppImage pause
./OpenBoxSync-x86_64.AppImage resume
./OpenBoxSync-x86_64.AppImage quit

# Standalone diagnostics (work without a running daemon; accept --home <DIR> or OPENBOXSYNC_HOME)
./OpenBoxSync-x86_64.AppImage health-check
./OpenBoxSync-x86_64.AppImage auth-test [--refresh]
```

---

## Ignore Rules & `.boxignore`

- **Built-in ignores (always skipped):** editor temp/lock files (`*.swp`, `*~`, `.~lock.*`, `.DS_Store`), internal transfer/marker files (`*.boxpart`, `.openboxsync-root`, `..openboxsync-root.tmp.*`, legacy `.boxsync-root`, `..boxsync-root.tmp.*`), and Box cloud-native virtual files (`web_link`, `.boxnote`).
- **`.git` directories:** Synced by default unless explicitly listed in `.boxignore`.
- **`.boxignore`:** Place a `.boxignore` file at the root of any synced folder using `.gitignore`-style globs, directory suffixes (`build/`, `.git/`), and negation rules (`!important.log`).

---

## Building & Verifying from Source

### System Build Dependencies (Ubuntu / Debian)

```bash
sudo apt-get update && sudo apt-get install -y \
  pkg-config squashfs-tools curl \
  libgl1-mesa-dev libwayland-dev libxkbcommon-dev \
  libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

### Build, Lint, Test & Package

```bash
# Run all unit & wiremock integration suites across the 3-crate workspace
cargo test --workspace

# Enforce zero Clippy warnings across all targets
cargo clippy --workspace --all-targets -- -D warnings

# Build release binaries, verify zero-GUI/GPU daemon ldd gate, and package dist/OpenBoxSync-x86_64.AppImage
./scripts/build-appimage.sh
```

### Optional Live Box Sandbox Burn-In (`#[ignore]`)

To run the end-to-end live integration suite against a disposable non-root Box test folder (`folder_id != "0"`):

```bash
./dist/OpenBoxSync-x86_64.AppImage --home /tmp/openboxsync-live.home auth-test --login \
  --client-id "<CLIENT_ID>" --client-secret "<CLIENT_SECRET>"

BOXSYNC_LIVE_HOME=/tmp/openboxsync-live.home \
BOXSYNC_LIVE_TEST_FOLDER_ID="<NON_ZERO_SANDBOX_FOLDER_ID>" \
  cargo test -p openboxsync-core --test phase6_live_box -- --ignored --nocapture
```

---

## Workspace Layout

- `crates/openboxsync-core` — Portable/real-home path resolution & host subprocess env sanitizer, self-cleaning WAL SQLite store, startup health validator, dual auth providers, HTTP/2 Box API client, streaming `/plan` chunked delta uploader & resumable `.boxpart` downloader, 3-way reconciler, and two-lane priority queue.
- `crates/openboxsync-daemon` (`openboxsync`) — Headless `tokio` daemon, subtree-scoped `inotify` watcher, Unix socket IPC server/client, `ksni` `StatusNotifierItem` tray + watcher probe, FreeDesktop notifications, and CLI subcommands.
- `crates/openboxsync-ui` (`openboxsync-ui`) — Short-lived `eframe`/`egui` `--ui` helper (`--setup`, `--folders`, `--conflicts`, `--recovery`, and pure-`egui` fallback directory picker).
- `scripts/build-appimage.sh` — Reproducible Type-2 `.AppImage` builder with strict `ldd` zero-GUI/GPU link verification.

---

## Contributing, Security & License

- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the branch, testing, and regression-gate protocol.
- **Security:** See [`SECURITY.md`](SECURITY.md) for private vulnerability reporting.
- **License:** Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [`LICENSE`](LICENSE).
- **Disclaimer:** **Unofficial — not affiliated with Box, Inc. Provided "AS IS" without warranty of any kind.**
