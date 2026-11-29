# BoxSync — Portable Linux Client for Box

A lightweight, single-binary **Rust** `.AppImage` client for **Box** (including Enterprise/University SSO accounts such as `university.box.com`), purpose-built for Linux desktops (verified on Ubuntu 26.04 LTS + KDE Plasma 6 Wayland).

`BoxSync` combines a ~13 MB idle-RAM headless sync daemon and native `StatusNotifierItem` system tray with an on-demand GUI helper that exits completely when closed—leaving **zero GUI/GPU driver memory** resident during background operation and **zero host footprint** outside its portable `.AppImage.home/` folder and your chosen sync directories.

---

## Key Capabilities & Architectural Guarantees

- **Strict `.AppImage.home/` Portable Isolation:**
  - 100% of configuration, OAuth 2.0 / CLI credentials (`0600`), SQLite WAL database (`state.sqlite`), Unix domain IPC socket (`run.sock`, `0600`), temporary files, and rotating logs (`2 × 5 MB` max) live inside `BoxSync-x86_64.AppImage.home/` (`0700`).
  - Real OS user home paths (`~/Box` default sync directory and optional `~/.config/autostart/boxsync.desktop`) are resolved directly from `/etc/passwd` (`getpwuid_r`), never blindly `$HOME`, so synced multi-gigabyte datasets are never accidentally written inside `.AppImage.home/`.
- **Split-Process Zero-GUI-Bloat Memory Model:**
  - **Always-on daemon (`boxsync`):** Async `tokio` HTTP/2 engine + pure-Rust D-Bus `ksni` tray + `notify-rust` desktop notifications. Links strictly `libc`, `libm`, `libgcc_s`, `linux-vdso`, and `ld-linux` (enforced by an `ldd` build gate—zero Wayland/X11/OpenGL/Vulkan/GTK/Qt/`libdbus`/OpenSSL dependencies).
  - **Short-lived GUI (`boxsync --ui` -> `boxsync-ui`):** `eframe`/`egui` helper connecting over `run.sock` for the Setup Wizard, Selective Sync folder tree, conflict resolver, and recovery console. Closing the window terminates `boxsync-ui` so Linux reclaims 100% of GUI/GPU RAM immediately.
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
  - **Startup Health Validator:** Verifies `/etc/machine-id`, `/proc/self/mountinfo` mount presence, and per-root `.boxsync-root` UUID markers before enabling sync workers—entering `PausedNeedsRecovery` instead of propagating false mass deletions if a drive is unmounted or `.AppImage.home` is copied to a new PC.
  - **Mass-Delete Circuit Breaker:** Auto-pauses and alerts if `> 50` local files are deleted in a single batch. Remote Box deletes `unlink` directly on Linux (never filling `.AppImage.home/.local/share/Trash`).
  - **500 MB Conflict Split:** Files `< 500 MB` auto-save `<stem> (conflicted copy YYYY-MM-DD <host>).<ext>`; files `>= 500 MB` pause as `ConflictPendingUser` so you choose **Keep Local**, **Keep Box**, or **Keep Both** before transferring gigabytes.

---

## Quick Start (Portable AppImage Deployment)

1. **Place the AppImage and create its sibling `.AppImage.home` folder:**
   ```bash
   mkdir -p ~/Applications/BoxSync
   cp dist/BoxSync-x86_64.AppImage ~/Applications/BoxSync/
   chmod 0755 ~/Applications/BoxSync/BoxSync-x86_64.AppImage
   mkdir -m 0700 -p ~/Applications/BoxSync/BoxSync-x86_64.AppImage.home
   ```
   When `BoxSync-x86_64.AppImage.home/` exists next to `BoxSync-x86_64.AppImage`, the AppImage runtime automatically isolates `$HOME` to that folder while `BoxSync` resolves your real `/home/<user>/Box` sync path via `/etc/passwd`.

2. **Launch `BoxSync`:**
   ```bash
   ~/Applications/BoxSync/BoxSync-x86_64.AppImage
   ```
   On first run, the daemon registers the system tray icon and automatically opens the 3-step **Setup Wizard** (`--ui --setup`).

---

## Box Authentication Setup (University SSO / Custom OAuth 2.0 App)

`BoxSync` supports two authentication backends inside `.AppImage.home/auth/`:

### Option A: Native OAuth 2.0 Browser Login (Recommended — Zero External Dependencies)

Works with personal Box accounts and university/enterprise SSO accounts that allow user OAuth2 apps (verified against `university.box.com` without requiring IT admin approval):

1. Open the [Box Developer Console](https://app.box.com/developers/console) (sign in via SSO if applicable, e.g., `university.box.com`) and click **Create Platform App** -> **Custom App**.
2. Choose **User Authentication (OAuth 2.0)** and create the app.
3. Open the **Configuration** tab:
   - **OAuth 2.0 Redirect URI:** set to `http://127.0.0.1:53682/callback`
   - **Application Scopes:** check **Read all files and folders stored in Box** and **Write all files and folders stored in Box**
   - Leave *Make API calls using the as-user header* **unchecked** (avoids requiring enterprise admin approval).
   - Click **Save Changes**.
4. Copy the **Client ID** and **Client Secret** into Step 2 of the `BoxSync` Setup Wizard and click **Sign in with Browser** (or authenticate from the CLI):
   ```bash
   ~/Applications/BoxSync/BoxSync-x86_64.AppImage auth-test \
     --login \
     --client-id "<YOUR_CLIENT_ID>" \
     --client-secret "<YOUR_CLIENT_SECRET>"
   ```

### Option B: Official `@box/cli` Bridge Fallback

If an enterprise locks down custom OAuth2 apps completely, authenticate with Box's first-party CLI (`box login -d`) and select `@box/cli` in the Setup Wizard (or run `auth-test --provider cli`). All REST API calls, event polling, and delta transfers still execute natively in Rust.

---

## CLI & On-Demand UI Reference

Running `BoxSync-x86_64.AppImage` with no arguments starts the background daemon + KDE Wayland tray. When the daemon is running, invoke the same `.AppImage` to control it over `.AppImage.home/run.sock` or open individual UI tabs on demand:

```bash
# On-demand GUI windows (process exits completely on window close)
./BoxSync-x86_64.AppImage --ui --setup       # First-Run / Auth Setup Wizard
./BoxSync-x86_64.AppImage --ui --folders     # Selective Sync Tree, Modes & Drive Mapping
./BoxSync-x86_64.AppImage --ui --conflicts   # >= 500 MB Conflict Resolver
./BoxSync-x86_64.AppImage --ui --recovery    # Mount / Machine-ID / Circuit-Breaker Recovery

# Daemon IPC control commands (append --json for machine-readable output)
./BoxSync-x86_64.AppImage status
./BoxSync-x86_64.AppImage sync [--root-id <ID>]
./BoxSync-x86_64.AppImage scan [--root-id <ID>]   # Forces immediate local scan (including LowFreqClone roots)
./BoxSync-x86_64.AppImage pause
./BoxSync-x86_64.AppImage resume
./BoxSync-x86_64.AppImage quit

# Standalone diagnostics (work without a running daemon; accept --home <DIR>)
./BoxSync-x86_64.AppImage health-check
./BoxSync-x86_64.AppImage auth-test [--refresh]
```

---

## Ignore Rules & `.boxignore`

- **Built-in ignores (always skipped):** editor temp/lock files (`*.swp`, `*.swo`, `*~`, `.~lock.*`, `~$*`, `.#*`, `#*#`, `.DS_Store`), internal transfer/marker files (`*.boxpart`, `.boxsync-root`, `..boxsync-root.tmp.*`), and Box cloud-native virtual files (`web_link`, `.boxnote`).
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

# Build release binaries, verify zero-GUI/GPU daemon ldd gate, and package dist/BoxSync-x86_64.AppImage
./scripts/build-appimage.sh
```

### Optional Live Box Sandbox Burn-In (`#[ignore]`)

To run the end-to-end live integration suite against a disposable non-root Box test folder (`folder_id != "0"`):

```bash
./dist/BoxSync-x86_64.AppImage --home /tmp/boxsync-live.home auth-test --login \
  --client-id "<CLIENT_ID>" --client-secret "<CLIENT_SECRET>"

BOXSYNC_LIVE_HOME=/tmp/boxsync-live.home \
BOXSYNC_LIVE_TEST_FOLDER_ID="<NON_ZERO_SANDBOX_FOLDER_ID>" \
  cargo test -p boxsync-core --test phase6_live_box -- --ignored --nocapture
```

---

## Workspace Layout

- `crates/boxsync-core` — Portable/real-home path resolution, self-cleaning WAL SQLite store, startup health validator, dual auth providers, HTTP/2 Box API client, streaming `/plan` chunked delta uploader & resumable `.boxpart` downloader, 3-way reconciler, and two-lane priority queue.
- `crates/boxsync-daemon` (`boxsync`) — Headless `tokio` daemon, subtree-scoped `inotify` watcher, Unix socket IPC server/client, `ksni` KDE Wayland tray, FreeDesktop notifications, and CLI subcommands.
- `crates/boxsync-ui` (`boxsync-ui`) — Short-lived `eframe`/`egui` `--ui` helper (`--setup`, `--folders`, `--conflicts`, `--recovery`).
- `scripts/build-appimage.sh` — Reproducible Type-2 `.AppImage` builder with strict `ldd` zero-GUI/GPU link verification.
