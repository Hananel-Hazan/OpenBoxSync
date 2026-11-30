# OpenBoxSync — Unofficial Portable Linux Client for Box

> **Disclaimer:** **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Warranty & License:** **Provided "AS IS" without warranty of any kind**, express or implied, under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [`LICENSE`](LICENSE), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`SECURITY.md`](SECURITY.md).

A lightweight, portable **Rust** `.AppImage` sync client for **Box** (supporting Personal, Business/Enterprise, University SSO, and Box GovCloud accounts), built for modern Linux desktops across Wayland and X11 (`x86_64` and `aarch64`, Ubuntu 22.04 LTS / `glibc >= 2.35` baseline).

`OpenBoxSync` pairs a ~13 MB idle-RAM headless sync daemon and pure-Rust `StatusNotifierItem` system tray with a short-lived GUI helper (`--ui`) that exits completely when closed—leaving **zero GUI/GPU driver memory** resident during background operation and **zero host footprint** outside its state directory and your chosen sync folders.

---

## Key Capabilities & Architectural Guarantees

- **Portable `.AppImage.home/` & Standard `~/.local/share/openboxsync` Modes:**
  - 100% of configuration, OAuth 2.0 / CLI credentials (`0600`), SQLite WAL database (`state.sqlite`), Unix domain IPC socket (`run.sock`, `0600`), temporary files, and rotating logs (`2 × 5 MB` max, `openboxsync.log` + `.1`) live inside `<AppImageName>.home/` (`0700`) in portable mode, or `~/.local/share/openboxsync` (`0700`) in standard mode (`--home`, `OPENBOXSYNC_HOME`, and legacy `BOXSYNC_HOME` overrides supported).
  - Real OS user home paths (`~/Box` default sync directory, strictly opt-in `~/.config/autostart/openboxsync.desktop` and `~/.local/share/applications/openboxsync.desktop`, and sanitized host subprocess spawns for `xdg-open`, `kdialog`, and `zenity`) are resolved directly from `/etc/passwd` (`getpwuid_r`), never blindly `$HOME`—so synced multi-gigabyte datasets and browser profiles are never buried inside `.AppImage.home/`.
- **Split-Process Zero-GUI-Bloat Memory Model:**
  - **Always-on daemon (`openboxsync`):** Async `tokio` HTTP/2 engine + pure-Rust `/dev/fuse` virtual filesystem + pure-Rust D-Bus `ksni` tray (`32×32`/`64×64` HiDPI 3D kraft-cardboard open-box icons, auto-tucking via passive `StatusNotifierItem` status during normal operation with a 1-click *Pin Icon to Panel* override) + `notify-rust` desktop notifications. Links strictly `libc`, `libm`, `libgcc_s`, `linux-vdso`, and `ld-linux` (enforced in CI by `readelf -d` + `ldd` gates—zero Wayland/X11/OpenGL/Vulkan/GTK/Qt/`libdbus`/OpenSSL/`libfuse` dependencies).
  - **Short-lived GUI (`openboxsync --ui` -> `openboxsync-ui`):** `eframe`/`egui` helper connecting over `run.sock` for the guided Setup Wizard, Selective Sync folder tree, Pin/Unpin & Hydration Cache controls, conflict resolver, recovery console, and pure-`egui` fallback directory picker, with embedded Hebrew/RTL BiDi layout and host Unicode font fallback. Closing the window terminates `openboxsync-ui` so Linux reclaims 100% of GUI/GPU RAM immediately.
- **500K+ File Selective Sync & Three Per-Folder Sync Modes:**
  - **Zero Unselected & Unpinned DB Bloat:** Unselected Box folders/files (and unpinned clean `OnlineOnly` items) are never stored in SQLite. Deselecting a folder verifies no dirty local edits are lost, unlinks clean local copies directly, leaves Box untouched, removes tracking rows, and runs `PRAGMA incremental_vacuum` + `wal_checkpoint(TRUNCATE)`.
  - **`ActiveTwoWay`:** Real-time subtree-scoped `inotify` local watches (1.5s settle debounce with cross-subfolder `(dev, ino)` move safety) + delta `BoxEvent` stream reconciliation (`GET /2.0/events`).
  - **`LowFreqClone` ("Clone"):** Full two-way sync **without** `inotify` watches; applies remote Box events live and scans local disk once every 24 hours or on manual `scan` / *Sync Now*.
  - **`OnlineOnly` ("On-Demand Virtual Files"):** Rootless pure-Rust `/dev/fuse` + `fusermount3` virtual mount exposing cloud file/folder names and real cloud sizes at **`0 bytes` local disk usage** (`st_blocks = 0`, `du -sh` reports `0B`). Streams fixed `4 MiB` HTTP `Range` + `If-Range` chunks on demand inside a configurable **Max Cache Size** (seamlessly streaming files larger than the cache cap without `ENOSPC`), sweeps closed clean unpinned blocks back to **`0 bytes` when idle** after **Idle Clean-Up Timeout**, locks dirty edits in SQLite until Box confirms upload, blocks background thumbnailer/indexer download storms, preserves editor atomic saves (`rename(tmp, target)`) as in-place Box file versions, and supports per-file/subfolder **Always Keep Offline** (`pin` / `unpin`) overrides.
  - **Opt-In Cross-Desktop File & Directory Badges:** Recursive folder status roll-up (`🔄 Syncing` > `⚠️ Error` > `⛅ Partial Offline` / `✅ Offline` > `☁️ Online-Only`) rendered built-in inside `openboxsync --ui --folders`, with strictly opt-in, zero-leftover host integrations (`badges install | uninstall | status`) for **KDE Plasma 6 Dolphin**, **GNOME Files (`Nautilus`)**, **Cinnamon (`Nemo`)**, **MATE (`Caja`)**, and **XFCE (`Thunar`)**.
  - **Custom Folder Mapping & Instant Server-Side Moves:** Map individual folders (e.g., multi-gigabyte datasets) to secondary drives via `local_override_path`. Tracks `(dev, ino)` + `(size, sha1)` so local `mv`/renames become instant Box `PUT /2.0/files/{id}` updates without re-uploading.
- **8 GB Chunked Delta Uploads & Two-Lane Priority Queue:**
  - **Fast Lane (`< 20 MB`):** Concurrent multipart uploads (`If-Match: <etag>`) that never stall behind large transfers.
  - **Heavy Lane (`>= 20 MB`):** Streaming O(1)-RAM part hashing (`SHA-1` + `SHA-512`), `POST /files/{file_id}/upload_sessions`, `POST /files/upload_sessions/{id}/plan` server-side chunk reuse (uploading **only** modified parts via `PUT` `Content-Range`), and `/commit` with `202 Accepted` polling.
  - **Resumable Downloads:** Streams to sibling `<name>.boxpart` with HTTP `Range` + `If-Range`, verifies whole-file `SHA-1`, and restores remote `content_modified_at` mtime before atomic `rename()`.
- **Deletion, Shared-Folder, Plan-Cap & Filesystem Safety Guardrails:**
  - **Startup Health Validator & Legacy Marker Compatibility:** Verifies `/etc/machine-id`, `/proc/self/mountinfo` mount presence, and per-root `.openboxsync-root` UUID markers (seamlessly honoring legacy `.boxsync-root` markers) before enabling sync workers—entering `PausedNeedsRecovery` instead of propagating false mass deletions if an external drive is unmounted or `.AppImage.home` is copied to a new PC.
  - **Mass-Delete Circuit Breaker & Direct Unlink:** Auto-pauses and alerts if `> 50` local files are deleted in a single batch. Remote Box deletes `unlink` directly on Linux (never filling `.AppImage.home/.local/share/Trash`).
  - **Non-Destructive `403` Read-Only & `413`/`507` Quota Handling:** Local edits in read-only (`403`) shared Box folders are preserved as `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>` while Box's authoritative file is restored. Rejected uploads (`403`, `413` Personal 250 MB file cap, `507` quota full, `409` name conflict) fail fast with zero retry loops and surface clear warnings in the UI/CLI.
  - **Case-Collision & Secondary Drive (`exFAT`/`NTFS`) Safety:** Pre-checks sibling case-only filename collisions on Linux case-sensitive filesystems before uploading, tolerates `EPERM`/`EOPNOTSUPP` `chmod` on non-POSIX drives outside `.AppImage.home`, and disables synthetic `(dev, ino)` move inference on `exFAT`/`NTFS`/`FUSE`/`CIFS` mounts.
  - **500 MB Conflict Split:** Files `< 500 MB` auto-save `<stem> (conflicted copy YYYY-MM-DD <host>).<ext>`; files `>= 500 MB` pause as `ConflictPendingUser` so you choose **Keep Local**, **Keep Box**, or **Keep Both** before transferring gigabytes.

---

## Compatibility Matrix

| Category | Supported Environments & Behavior |
| :--- | :--- |
| **CPU Architectures** | `x86_64` (`amd64`) and `aarch64` (`arm64`) Type-2 `.AppImage` releases |
| **Linux Baseline** | `glibc >= 2.35` (built on **Ubuntu 22.04 LTS**): Ubuntu 22.04 / 24.04 / 26.04+, Debian 12+, Linux Mint 21+, Pop!\_OS 22.04+, Fedora 36+, RHEL / AlmaLinux / Rocky 9+, openSUSE Leap 15.6+ / Tumbleweed, Arch Linux |
| **Display Servers** | Wayland and X11 (`eframe`/`glow` on-demand `--ui`, headless daemon requires neither) |
| **Desktop Environments** | KDE Plasma 5/6, XFCE, Cinnamon, MATE, Budgie, COSMIC (native `StatusNotifierItem` tray); vanilla GNOME Shell (via *AppIndicator* extension **or** built-in opt-in Application Menu `.desktop` shortcut); Sway / Hyprland / i3 (built-in pure-`egui` fallback folder picker) |
| **File Manager Badges (Opt-In)** | **KDE Plasma 6 Dolphin** (`KF6` `KOverlayIconPlugin` + KDE Service Menu — primary tested setup); **GNOME Files (`Nautilus`)**, **Cinnamon (`Nemo`)**, **MATE (`Caja`)**, and **XFCE (`Thunar`)** (community-supported via stdlib Python extension + `gio` emblems + reversible `uca.xml` actions) |
| **Box Account Tiers** | Personal Free (non-retrying `413` 250 MB cap & `507` quota warnings; 2FA required for Developer Console), Personal Pro, Business / Enterprise, University / Institutional SSO (Shibboleth / Okta / Azure AD), and **Box GovCloud** (`*.box-gov.com`) |
| **Shared Folder Roles** | Editor / Co-owner (full two-way sync) and Viewer / Uploader (`403` read-only protection preserves local edits as `(read-only local copy ...)` without data loss) |
| **Local Sync Filesystems** | `ext4`, `btrfs`, `xfs`, `zfs` (full POSIX `(dev, ino)` instant move detection); `exFAT`, `NTFS` (`ntfs3` / `fuseblk`), `vfat`, `CIFS`/`SMB`, `FUSE` (`chmod`-tolerant + `(size, sha1)` move fallback) |

---

## Installation & Deployment Modes: Portable vs. Standard

Download `OpenBoxSync-x86_64.AppImage` (or `OpenBoxSync-aarch64.AppImage`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Hananel-Hazan/OpenBoxSync/releases), then verify the checksum:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
chmod 0755 OpenBoxSync-x86_64.AppImage
```

`OpenBoxSync` supports two state-storage modes out of the box:

| Feature | Mode A: Portable `.AppImage.home/` Mode | Mode B: Standard `~/.local/share/openboxsync` Mode |
| :--- | :--- | :--- |
| **How to activate** | Create `<AppImageName>.home/` beside the `.AppImage` | Run the `.AppImage` directly (no `.home` folder) |
| **Config, Auth, DB & Logs** | `<AppImageName>.home/` (`0700`) | `~/.local/share/openboxsync/` (`0700`) |
| **Host `~/.local/share` footprint** | **Zero** (100% self-contained next to the binary) | Standard XDG user data directory |
| **Default sync folder (`~/Box`)** | Real `/home/<user>/Box` via `/etc/passwd` | Real `/home/<user>/Box` via `/etc/passwd` |
| **Browser / Dialog `$HOME`** | Sanitized back to real `/home/<user>` | Native `/home/<user>` |

### Mode A: Portable `.AppImage.home/` Deployment (Zero Host Footprint)

```bash
mkdir -p ~/Applications/OpenBoxSync
mv OpenBoxSync-x86_64.AppImage ~/Applications/OpenBoxSync/
mkdir -m 0700 -p ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage.home

~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage
```

### Mode B: Standard Linux XDG Deployment (`~/.local/share/openboxsync`)

```bash
mkdir -p ~/.local/bin
mv OpenBoxSync-x86_64.AppImage ~/.local/bin/openboxsync
~/.local/bin/openboxsync
```

*(Custom state directories can also be selected explicitly via `--home <DIR>` or `OPENBOXSYNC_HOME=<DIR>`.)*

### Upgrading from Legacy `BoxSync` (`v0.1.x`)

`OpenBoxSync` (`v0.2.0+`) is seamlessly backward-compatible with existing `BoxSync` state directories and `.boxsync-root` sync folder markers (no re-download or re-upload required):

1. Stop the running `BoxSync` daemon cleanly: `~/Applications/BoxSync/BoxSync-x86_64.AppImage quit`
2. Place `OpenBoxSync-x86_64.AppImage` in `~/Applications/OpenBoxSync/` and copy/move `BoxSync-x86_64.AppImage.home` to `~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage.home` (`chmod 0700`).
3. Remove any legacy `~/.config/autostart/boxsync.desktop` file if autostart was enabled (`OpenBoxSync` self-heals `~/.config/autostart/openboxsync.desktop` automatically on startup).
4. Run `~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage health-check` and start `OpenBoxSync-x86_64.AppImage`.

---

## Linux Distro & Desktop Notes

- **AppImage `libfuse2` Requirement (or Zero-FUSE Extraction):**
  - Type-2 `.AppImage` runtimes `dlopen` `libfuse.so.2`, while newer distros install `fuse3` by default. If launching the `.AppImage` prints `dlopen(): error loading libfuse.so.2`, install the `fuse2` runtime library for your distro:
    - **Ubuntu 24.04+ / Debian 13+:** `sudo apt install libfuse2t64`
    - **Ubuntu 22.04 / Debian 12 / Mint 21:** `sudo apt install libfuse2`
    - **Fedora / RHEL 9+:** `sudo dnf install fuse-libs`
    - **Arch Linux:** `sudo pacman -S fuse2`
  - **Zero-FUSE alternative:** Run with `APPIMAGE_EXTRACT_AND_RUN=1 ./OpenBoxSync-x86_64.AppImage` or unpack once via `./OpenBoxSync-x86_64.AppImage --appimage-extract` and run `./squashfs-root/AppRun`.
- **GNOME Shell & Trayless Desktops:**
  - Vanilla GNOME Shell does not display `StatusNotifierItem` tray icons unless the [AppIndicator and KStatusNotifierItem Support](https://extensions.gnome.org/extension/615/appindicator-support/) extension (`sudo apt install gnome-shell-extension-appindicator`) is enabled.
  - `OpenBoxSync` automatically detects whether `StatusNotifierWatcher` is present on D-Bus (`health-check` / Step 1 of the Setup Wizard). On trayless desktops, enable **Show in Application Menu** in the UI to install a self-healing `~/.local/share/applications/openboxsync.desktop` launcher with quick desktop actions (*Open Folders*, *Setup Wizard*, *Resolve Conflicts*, *Safety Recovery*, *Quit Daemon*), or control the daemon via CLI subcommands.
- **Native Folder Dialogs:** `OpenBoxSync` uses `kdialog` on KDE and `zenity` on GTK/GNOME desktops (with sanitized real `HOME`), and falls back automatically to a built-in pure-`egui` directory picker when neither utility is installed.

---

## Box Authentication Setup (Guided BYOA OAuth 2.0 or `@box/cli`)

`OpenBoxSync` ships **zero maintainer-operated auth servers or shared OAuth secrets**. Your credentials and rotating tokens stay strictly inside `<state_root>/auth/` (`0600`):

### Option A: Native OAuth 2.0 Browser Login (Recommended — Zero External Dependencies)

Works with Personal Box accounts, Business/Enterprise & University SSO accounts that allow user OAuth 2.0 apps, and Box GovCloud (`*.box-gov.com`):

1. Open the [Box Developer Console](https://app.box.com/developers/console) (or [GovCloud Console](https://app.box-gov.com/developers/console)) and sign in.
   - *Note for Personal Box accounts:* Box requires **2-Factor Authentication (2FA)** to be enabled in your Box Account Settings before opening the Developer Console.
2. Click **Create Platform App** -> **Custom App**, select **User Authentication (OAuth 2.0)**, and create the app.
3. Open the **Configuration** tab:
   - **OAuth 2.0 Redirect URI:** `http://127.0.0.1:53682/callback` *(use the 1-click **Copy Redirect URI** and **Check Port** buttons in Step 2 of the Setup Wizard)*
   - **Application Scopes:** check **Read all files and folders stored in Box** and **Write all files and folders stored in Box**
   - Leave *Make API calls using the as-user header* **unchecked** (avoids requiring enterprise admin approval).
   - Click **Save Changes**.
4. Paste the **Client ID** and **Client Secret** into Step 2 of the `OpenBoxSync` Setup Wizard and click **Sign In with Box (Browser)** (or authenticate via CLI):
   ```bash
   ./OpenBoxSync-x86_64.AppImage auth-test \
     --login \
     --client-id "<YOUR_CLIENT_ID>" \
     --client-secret "<YOUR_CLIENT_SECRET>"
   ```

### Option B: Official `@box/cli` Bridge Fallback

If your enterprise locks down custom OAuth 2.0 apps completely, install Box's official first-party CLI (`@box/cli`) and sign in directly from Step 2 of the Setup Wizard (which streams live `@box/cli` output, opens the browser in your real `$HOME`, and supports instant cancel) or via `auth-test --provider cli --login`. All REST v2.0 calls, `/2.0/events` long-polling, and 8 GB chunked delta transfers still run natively in Rust.

---

## Online-Only Virtual Filesystem, Hydration Cache & File Manager Badges (`v0.3.0`)

### 1. Online-Only Mode & Zero-At-Rest Hydration Cache

Any selected folder in `openboxsync --ui --folders` can be set to **`Online-Only (On-Demand)`** (requires `/dev/fuse` + `fusermount3`, typically provided by the distro's `fuse3` package):

- **`0 B` Local Disk Usage at Rest:** Unpinned files report their full Box cloud byte size in `ls -lh` and file managers while reporting `st_blocks = 0` (`du -sh` shows `0B`) and writing zero unpinned rows to SQLite.
- **Chunked LRU Streaming (`4 MiB` Blocks):** Opening a file fetches only the requested `4 MiB` byte ranges (`Range` + `If-Range`) inside **Max Cache Size** (`max_cache_bytes`), allowing you to stream files larger than the cache limit (e.g., an `8 GB` dataset or video inside a `2 GB` cache cap) without `ENOSPC`.
- **Automatic Idle Clean-Up (`0 B` When Idle):** Closed, clean, unpinned cached blocks older than **Idle Clean-Up Timeout** (`idle_evict_secs`, default `300s`) are automatically swept back to **`0 bytes`**, or cleared immediately via **Empty Cache Now** / `openboxsync cache empty`.
- **Configurable Cache Location:** Defaults to `<state_root>/hydration-cache/` (inside `.AppImage.home/` in portable mode or `~/.local/share/openboxsync/` in standard mode) and can be moved live to another drive (`openboxsync cache move <DIR>` or GUI picker), with bidirectional loop checks preventing overlap with any sync folder.
- **Dirty-Edit Lock, Atomic Saves & Anti-Storm Guard:**
  - Modified files are materialized into copy-on-write staging and strictly locked in SQLite against LRU pressure, idle sweeps, Wi-Fi drops, and restarts until Box confirms upload (preserving `<stem> (read-only local copy ...)` on `403` shared folders).
  - Editor atomic-save workflows (`rename(tmp, target)` used by Kate, LibreOffice, and GIO/GTK apps) update the existing Box file ID as a new version—preserving Box version history and shared links—while keeping editor temp/lock files local-only.
  - Background desktop crawlers and thumbnailers (`kioworker`, `kio_thumbnail`, `baloo_file_extractor`, `tumblerd`, `tracker-extract-3`, `localsearch-extractor`, `ffmpegthumbnailer`, `updatedb`, `plocate`) are automatically blocked from hydrating unpinned files above the **Thumbnailer Guard** threshold (default `2 MiB`).
- **Per-File & Subfolder Pinning (*Always Keep Offline*):** Pin individual files or subfolders inside an `Online-Only` root via `openboxsync --ui --folders`, right-click file manager menus, `openboxsync pin <PATH>` / `unpin <PATH>`, or `setfattr -n user.openboxsync.pin -v 1 <PATH>`.

### 2. Opt-In Cross-Desktop File & Directory Badges

Status badges (`☁️ Online-Only`, `✅ Offline`, `⛅ Partial Offline`, `🔄 Syncing`, `⚠️ Error`) roll up recursively from child files to parent directories across **both** `Online-Only` and `ActiveTwoWay` / `LowFreqClone` roots. They are always visible inside `openboxsync --ui --folders`, and can optionally be enabled in your Linux file manager:

```bash
# Opt in to host file-manager badges & right-click menus (or toggle in --ui --folders)
./OpenBoxSync-x86_64.AppImage badges install
./OpenBoxSync-x86_64.AppImage badges status

# Cleanly remove 100% of OpenBoxSync-managed plugins, emblems, and menus (zero leftovers)
./OpenBoxSync-x86_64.AppImage badges uninstall
```

| File Manager | Integration Installed (`RealUserHome`) | Host Prerequisites & Notes |
| :--- | :--- | :--- |
| **KDE Plasma 6 Dolphin** *(Primary tested setup)* | `~/.local/lib/qt6/plugins/kf6/overlayicon/openboxsync-dolphin-badges.so` (`KF6` `KOverlayIconPlugin`), `~/.local/share/kio/servicemenus/openboxsync.desktop`, user `QT_PLUGIN_PATH` env | Restart Dolphin (`dolphin --quit`) after enabling so Dolphin loads the overlay plugin. *(If using a generic Ubuntu 22.04 CI AppImage on a KF6 distro, installing `cmake extra-cmake-modules qt6-base-dev libkf6kio-dev libkf6coreaddons-dev` lets `badges install` compile the native `.so` automatically.)* |
| **GNOME Files (`Nautilus`)** *(Community-supported)* | `~/.local/share/nautilus-python/extensions/openboxsync_badges.py` | Install `python3-nautilus` (`nautilus-python`) and restart Nautilus (`nautilus -q`). |
| **Cinnamon (`Nemo`)** *(Community-supported)* | `~/.local/share/nemo-python/extensions/openboxsync_badges.py` | Install `python3-nemo` (`nemo-python`) and restart Nemo (`nemo -q`). |
| **MATE (`Caja`)** *(Community-supported)* | `~/.local/share/caja-python/extensions/openboxsync_badges.py` | Install `python3-caja` (`caja-python`) and restart Caja (`caja -q`). |
| **XFCE (`Thunar`)** *(Community-supported)* | Reversible OpenBoxSync `<action>` entries in `~/.config/Thunar/uca.xml` + GIO `metadata::emblems` helper | Right-click *OpenBoxSync -> Always Keep Offline / Make Online-Only / Refresh Status Badges* (`uca.xml` user actions are preserved intact on uninstall). |

> **Community Desktop Testing:** KDE Plasma 6 Wayland + Dolphin is our primary daily-tested environment. If you use GNOME Files, Nemo, Caja, or Thunar and notice emblem/menu quirks on your distro, please open a [Bug Report](../../issues/new?template=bug_report.md) with `openboxsync badges status` output!

---

## CLI & On-Demand UI Reference

Running `OpenBoxSync-<arch>.AppImage` with no arguments starts the background daemon + `StatusNotifierItem` tray. While running, invoke the same `.AppImage` to control the daemon over `<state_root>/run.sock` or open individual UI windows on demand:

```bash
# On-demand GUI windows (helper process exits completely on window close)
./OpenBoxSync-x86_64.AppImage --ui --setup       # Guided First-Run & Auth Setup Wizard
./OpenBoxSync-x86_64.AppImage --ui --folders     # Selective Sync Tree, Online-Only, Cache & Badges
./OpenBoxSync-x86_64.AppImage --ui --conflicts   # >= 500 MB Conflict Resolver
./OpenBoxSync-x86_64.AppImage --ui --recovery    # Mount / Machine-ID / Circuit-Breaker Recovery

# Daemon IPC control commands (append --json for machine-readable output)
./OpenBoxSync-x86_64.AppImage status
./OpenBoxSync-x86_64.AppImage sync [--root-id <ID>]
./OpenBoxSync-x86_64.AppImage scan [--root-id <ID>]   # Forces immediate local scan (including LowFreqClone roots)
./OpenBoxSync-x86_64.AppImage pause
./OpenBoxSync-x86_64.AppImage resume
./OpenBoxSync-x86_64.AppImage quit

# Online-Only hydration cache, pinning & file-manager badge commands
./OpenBoxSync-x86_64.AppImage cache status
./OpenBoxSync-x86_64.AppImage cache set [--max-gb <N> | --max-mb <N>] [--idle-evict-secs <SECS>] [--thumbnailer-guard-bytes <B>]
./OpenBoxSync-x86_64.AppImage cache move <NEW_CACHE_DIR>
./OpenBoxSync-x86_64.AppImage cache empty             # Immediately frees clean unpinned cache to 0 B
./OpenBoxSync-x86_64.AppImage pin <PATH>...           # Always Keep Offline (file or folder)
./OpenBoxSync-x86_64.AppImage unpin <PATH>...         # Make Online-Only (free clean local space)
./OpenBoxSync-x86_64.AppImage query-badges <PATH>...  # Query file & recursive directory badge status
./OpenBoxSync-x86_64.AppImage badges install | status | uninstall

# Standalone diagnostics (work without a running daemon; accept --home <DIR> or OPENBOXSYNC_HOME)
./OpenBoxSync-x86_64.AppImage health-check
./OpenBoxSync-x86_64.AppImage auth-test [--refresh] [--cloud-preset standard|govcloud]
```

---

## Ignore Rules & `.boxignore`

- **Built-in ignores (always skipped):** editor temp/lock files (`*.swp`, `*~`, `.~lock.*`, `.goutputstream-*`, `*.kate-swp`, `.DS_Store`), internal transfer/marker/hint files (`*.boxpart`, `.openboxsync-root`, `..openboxsync-root.tmp.*`, legacy `.boxsync-root`, `..boxsync-root.tmp.*`, `.noindex`), and Box cloud-native virtual files (`web_link`, `.boxnote`).
- **`.git` directories:** Synced by default unless explicitly listed in `.boxignore`.
- **`.boxignore`:** Place a `.boxignore` file at the root of any synced folder using `.gitignore`-style globs, directory suffixes (`build/`, `.git/`), and negation rules (`!important.log`).

---

## Building & Verifying from Source

### System Build Dependencies (Ubuntu 22.04+ / Debian 12+)

```bash
sudo apt-get update && sudo apt-get install -y \
  binutils cmake fuse3 pkg-config python3 squashfs-tools curl \
  libgl1-mesa-dev libwayland-dev libxkbcommon-dev \
  libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

*(Optional on KDE Frameworks 6 distros such as Ubuntu 24.10+ / 26.04+ / Debian 13+ to compile & bundle `openboxsync-dolphin-badges.so` during `./scripts/build-appimage.sh`: `sudo apt-get install -y extra-cmake-modules qt6-base-dev libkf6kio-dev libkf6coreaddons-dev`. Optional for cross-compiling `aarch64` on an `x86_64` host: `sudo apt-get install -y gcc-aarch64-linux-gnu libc6-dev-arm64-cross && rustup target add aarch64-unknown-linux-gnu`.)*

### Build, Lint, Test & Package

```bash
# Run all unit, wiremock & /dev/fuse integration suites across the 3-crate workspace
cargo test --workspace

# Enforce zero Clippy warnings across all targets
cargo clippy --workspace --all-targets -- -D warnings

# Build release binaries, enforce readelf -d + ldd zero-GUI/GPU/libfuse daemon gates, and emit AppImage + .sha256
./scripts/build-appimage.sh --arch x86_64
# Optional cross-build for ARM64:
./scripts/build-appimage.sh --arch aarch64
```

### Optional Live Box Sandbox Burn-In (`#[ignore]`)

To run the end-to-end live integration suite against a disposable non-root Box test folder (`folder_id != "0"`):

```bash
./dist/OpenBoxSync-x86_64.AppImage --home /tmp/openboxsync-live.home auth-test --login \
  --client-id "<CLIENT_ID>" --client-secret "<CLIENT_SECRET>"

OPENBOXSYNC_LIVE_HOME=/tmp/openboxsync-live.home \
OPENBOXSYNC_LIVE_TEST_FOLDER_ID="<NON_ZERO_SANDBOX_FOLDER_ID>" \
  cargo test -p openboxsync-core --test live_box_sandbox -- --ignored --nocapture
```

---

## Workspace Layout

- `crates/openboxsync-core` — Portable/real-home path resolution & host subprocess env sanitizer, self-cleaning WAL SQLite store (`pinned_items` & `dirty_staging_files`), startup health validator, dual auth providers (`Standard` / `GovCloud` / `Custom`), HTTP/2 Box API client, streaming `/plan` chunked delta uploader & resumable `.boxpart` downloader, zero-at-rest `HydrationCacheManager`, opt-in `badges` installer, 3-way reconciler (`403`/`413`/`507`/case-collision/`exFAT` hardened), and two-lane priority queue.
- `crates/openboxsync-daemon` (`openboxsync`) — Headless `tokio` daemon, pure-Rust `/dev/fuse` `OnlineOnly` virtual filesystem (`fuse_mount` + `user.openboxsync.*` xattrs), recursive folder badge status roll-up, subtree-scoped `inotify` watcher, Unix socket IPC server/client, `ksni` `StatusNotifierItem` tray + watcher probe, FreeDesktop notifications, and CLI subcommands.
- `crates/openboxsync-ui` (`openboxsync-ui`) — Short-lived `eframe`/`egui` `--ui` helper (`--setup`, `--folders`, `--conflicts`, `--recovery`, Hydration Cache & File Manager Badges panel, and pure-`egui` fallback directory picker).
- `integrations/` — Opt-in host file-manager plugins (`integrations/dolphin-badges/` `KF6` `KOverlayIconPlugin` CMake subproject and `integrations/filemanager-python/openboxsync_badges.py` stdlib client for `Nautilus`, `Nemo`, `Caja`, `gio`, and `Thunar`).
- `scripts/build-appimage.sh` — Multi-arch (`x86_64` / `aarch64`) Type-2 `.AppImage` builder with strict `readelf -d` + native `ldd` zero-GUI/GPU/Qt/GTK/`libdbus`/OpenSSL/`libfuse` link verification, integration bundling, and `.sha256` generation.

---

## Architecture, Roadmap, Contributing & License

- **Architecture & Safety Invariants:** See [`ARCHITECTURE.md`](ARCHITECTURE.md) for process topology, SQLite anti-bloat design, `/dev/fuse` virtual mount internals, and reconciliation guardrails.
- **Roadmap:** See [`ROADMAP.md`](ROADMAP.md) for completed milestones (`v0.2.0`, `v0.3.0`, `v0.3.1`) and future exploration.
- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the branch, testing, and regression-gate protocol.
- **Security:** See [`SECURITY.md`](SECURITY.md) for private vulnerability reporting.
- **License:** Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [`LICENSE`](LICENSE). `openboxsync-ui` embeds `NotoSansHebrew-Regular.ttf` (Copyright 2010–2020 Google LLC) under the **SIL Open Font License 1.1 (`OFL-1.1`)** — see [`assets/fonts/OFL-1.1.txt`](assets/fonts/OFL-1.1.txt).
- **Disclaimer:** **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc. Provided "AS IS" without warranty of any kind.**
