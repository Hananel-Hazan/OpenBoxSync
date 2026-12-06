# OpenBoxSync Roadmap

[← Back to README](README.md) · [Release Notes](CHANGELOG.md) · [Architecture](ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md)

> **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** under `AGPL-3.0-or-later` (see [`LICENSE`](LICENSE)).

---

## Released / Current Baseline — `v0.4.10` (Headless Linux, Server, HPC & Multi-User Backup Mode)

- [x] **Headless, SSH & Non-FUSE Server Operation:** Explicit `--headless` flag (`OPENBOXSYNC_HEADLESS=1`) plus automatic headless detection when `DISPLAY` and `WAYLAND_DISPLAY` are unset (zero D-Bus tray/notification/GUI calls), structured `--log-format json` logging, graceful non-FUSE operation for disk-backed roots, and standalone `openboxsync-headless-{x86_64,aarch64}.tar.gz` release binaries requiring only `glibc >= 2.35` (no `libfuse2` or desktop libraries).
- [x] **SSH Copy-Paste OAuth 2.0 & Unattended Box Server Auth (CCG & JWT):** Interactive/scripted `--manual-code` / `--auth-code` OAuth 2.0 login over SSH plus native pure-Rust Box **Client Credentials Grant** (`ccg`) and **JWT Server Auth** (`jwt`, `RS256`/`RS384`/`RS512`/`ES256` with Box Developer Console `boxAppSettings` PBES2 private-key decryption into `0600` `<state_root>/auth/`) and optional `As-User` impersonation.
- [x] **Complete CLI Lifecycle, `systemd` Service Generator & Bandwidth Controls:** Full `--json`-ready CLI parity (`setup`, `ls`, `roots list|add|move|remove|set-mode`, `deselect-subtree`, `conflicts list|resolve`, `recovery status|apply`, `bandwidth status|set`), `openboxsync service install|uninstall|status` (`systemd --user` with startup `ExecStart` self-healing + `--system`), deterministic `status --check` monitoring exit codes (`0`/`2`/`3`/`4`/`5`) with `--alert-cmd`, and live GCRA upload/download bandwidth rate limiting + configurable low-frequency scan intervals.
- [x] **Read-Only Multi-User System Backup Mode (`BackupUploadOnly` + `--system`):** Strictly one-way `local -> Box` backup mode with detached markers (`<state_root>/backup-markers/<uuid>.json`) guaranteeing zero writes/downloads/renames/deletes inside backed-up directories, paired with a hardened non-root `openboxsync-system.service` (`AmbientCapabilities=CAP_DAC_READ_SEARCH`, `ProtectHome=read-only`, `/var/lib/openboxsync` isolation, and sanitized `0644` `public-status.json` desktop monitor).

---

## Previous Milestone — `v0.4.9.2` (Box API Resilience, `@box/cli` Isolation & User-Configurable Ignore Rules)

- [x] **Stabilization & Edge-Case Hardening (`v0.4.9.2`):** Strict systemd D-Bus/keyring isolation and non-blocking lock cancellation for `@box/cli >= v4.9.0`, `< 20 MB` version-upload and `202`/`412` chunked-commit reconciliation, signed download URL redaction, literal-separator glob matching + nested `sub/.boxignore` parity across sync and `inotify` watches, burst-safe watcher prefix coalescing, serialized `UpdateIgnoreRules` with instant `OnlineOnly` FUSE cache invalidation, manual `SyncNow` support for `LowFreqClone` roots, and socket-error/shutdown hardening across GTK and KDE Dolphin badge plugins.
- [x] **Box API Resilience & `@box/cli` Hardening (`v0.4.9`):** Shared actor-wide `429 Retry-After` pacing + jitter across concurrent workers, Box `request_id` diagnostics + atomic API call telemetry, multipart `Content-Disposition` filename sanitization + ambiguous write-timeout reconciliation, strict `@box/cli >= v4.9.0` keyring isolation inside `.AppImage.home` (`box-cli.lock` serialization, supported callback port auto-selection, OAuth 2.0 vs JWT/CCG token handling, post-login `users:get me` verification), runtime CLI capability probing (`Check CLI` in Setup + `auth-test --provider cli [--code]`), and weekly upstream `@box/cli` compatibility CI.
- [x] **User-Configurable Ignore Rules, Presets & Noisy Folder Advisor (`v0.4.8`):** Global and per-folder ignore pattern management in GUI (**Settings → Ignored Files & Noisy Folder Advisor** + **My Folders** shortcut) and CLI (`openboxsync ignore list|add|remove|preset|test` and `openboxsync analyze-root`), one-click preset packs (Python/ML caches, compiled build outputs, IDE metadata, logs/temp, opt-in `.git/`), protected internal safety ignores, live pattern tester with pre-save match counts, `< 50 ms` Heavy/Noisy Folder Advisor (*Ignore Globally*, *Ignore This Folder*, *Make Online-Only (0 B)*), and instant zero-API-crawl non-destructive untracking + `inotify` unwatching when tightening rules or editing `.boxignore`.
- [x] **Second-Round Speed & Shortcut-Safety Hardening (`v0.4.7`):** Non-empty (`size > 0`) guard preventing `0-byte` files from stealing Box IDs during non-POSIX move matching, `O(N log N)` binary-searched folder-move descendant matching, shallow directory-scoped `inotify` reconciliation + untouched child-subfolder pruning (`0` untouched child Box API calls on single-file edits), `.boxignore`-aware `inotify` watches and `d_type`-pre-filtered `.boxpart` startup sweeps, instant `run.sock` IPC availability + lock-free idle `0`-query ticks + parallel deepest-first `OnlineOnly` FUSE unmounts on shutdown, smart cursor-backed `SyncNow` (`0` full cloud crawls when `/2.0/events` is caught up), continuous `Syncing` badge handoff across `OperationCoordinator`, and non-blocking async GTK (`Nautilus`/`Nemo`/`Caja`) + cached KDE `Dolphin` badge plugins.
- [x] **"Synced Local Copy" Indicators, Sub-5ms Batched Badges & Zero-Idle-CPU Polling:** Compact **"✔ Local Copy"** indicator on locally stored synced files and folders in **My Folders** (including `> 256`-item directories) plus refreshed cloud-check file-manager emblems (`Dolphin`, `Nautilus`, `Nemo`, `Caja`, `Thunar`) with version-tracked automatic refresh on upgrades, `2,000×` faster indexed prefix lookups + single-lock SQLite batch badge snapshots, live `inotify` dirty-prefix tracking (`0` per-file disk `stat` walks on watched folders), instant client-disconnect cancellation, idle/unfocused poll suspension (`0.0%` idle CPU), `50%+` fewer disk syscalls during scans/deselects, and XDG `app-openboxsync` desktop process accounting for KDE System Monitor.
- [x] **Unified My Folders Mount-Point Tree & Durable Preemptive Operation Coordinator:** Unified mount-point hierarchy with inline folder/file controls, SQLite-backed `pending_operations` queue (`1 = interactive` preempting background sync in `<1s`, `2 = incremental`, `3 = scheduled scan`), local-first disk delta reconciliation, adaptive `429` concurrency throttling, lossless `/2.0/events` batch pagination, unclean-shutdown `PRAGMA integrity_check` reassessment, and bulk-deletion circuit-breaker review actions (*Confirm & Delete*, *Restore from Box*, *Skip on This PC*).
- [x] **`O(1)` Folder Rename/Move, Shallow Root Moves & Shared-File Move Guidance:** Single-API-call (`PUT /2.0/folders/{id}`) subtree folder rename/move coalescing + indexed SQLite prefix rewrite across both POSIX (`ext4`) and non-POSIX-inode (`fuseblk`/VeraCrypt/NTFS/exFAT) drives without touching descendant files, fast non-recursive shallow root-directory move scanning, pre-write `inotify` self-echo suppression, and immediate desktop notifications + UI callouts (with 1-click *Keep a Separate Copy in Target Folder*) when Box rejects moving collaborator-owned shared items (`HTTP 403`).
- [x] **Periodic GitHub Update Check & Confirmed In-Place AppImage Self-Upgrade:** Low-frequency (`48h`) background check against GitHub Releases (toggleable in **Settings**, optional `"skip version"`, never auto-installing silently) offering a 1-click **Upgrade & Restart** (`openboxsync update`), verifying `SHA-256` checksums and ELF64/AppImage v2 headers on a sibling temp file before touching disk, atomically swapping `$APPIMAGE` (`0755`), cleanly unmounting `OnlineOnly` FUSE mounts on shutdown, and restarting the upgraded daemon and UI.

---

## Previous Milestone — `v0.4.0` (In-Place Folder Adoption & Subfolder `Online-Only` Carve-Outs)

- [x] **In-Place Folder Adoption & Interactive Difference Resolver:** Connect an existing populated local directory (such as a migrated Windows Box Sync / Box Drive folder or existing `~/Box` backup) via a strictly read-only pre-flight dry-run scan (`openboxsync adopt --dry-run` or `--ui --adopt`), size-gated SHA-1 `0 B` linking for identical, case-renamed (two-step temp rename), and moved files, smart recommendations (`±2s` tolerance, `0 B` truncation guard, `cp -r` bulk timestamp-reset anomaly detection), 4 one-click policy presets + per-item overrides, `> 50` remote-delete confirmation guard, and built-in Windows/Microsoft Office metadata & lock-file ignores (`desktop.ini`, `Thumbs.db`, `ehthumbs.db`, `$RECYCLE.BIN`, `System Volume Information`, `~$*.doc*/xls*/ppt*/vsd*`).
- [x] **Subfolder `Online-Only (0 B)` Carve-Outs & Native Offline Siblings:** Convert individual heavy subfolders inside an `ActiveTwoWay` or `LowFreqClone` root into `0 B` `/dev/fuse` `OnlineOnly` mounts (`make-online-only`, `--ui --folders`, post-adoption disk-space breakdown, or file-manager right-click menus) while keeping sibling working folders as plain offline Linux files; restore back to native local sync (`restore-local`) cleanly at any time.
- [x] **Mount-Boundary-Safe `NonRecursive` `inotify`, Smart Rename & Remote Auto-Heal:** Per-directory `NonRecursive` `inotify` watching skips `ExclusionRule` prefixes and virtual `fuse.*` mountpoints without crawling FUSE; parent moves and deselections unmount nested `OnlineOnly` carve-outs deepest-first; `rename-root` (and `--ui` *Rename / Move...*) atomically unmounts, renames/moves on Box & locally, updates parent exclusions, and remounts; and remote `/2.0/events` folder renames, moves, and deletions auto-heal live without crossing mount boundaries.

---

## Previous Milestone — `v0.3.1` (Passive System Tray Auto-Tuck & 3D HiDPI Icons)

- [x] **Passive `StatusNotifierItem` Auto-Tuck & Panel Pin Override:** Reports `ksni::Status::Passive` during normal `Idle`, `Syncing`, and `Paused` states so the tray icon tucks cleanly inside the desktop's *Status and Notifications* overflow popup without taskbar jitter on background `/2.0/events` polls, while escalating to `Active` for first-run setup, `NeedsAttention` for conflicts/errors/recovery, or `Active` when **Pin Icon to Panel** is toggled in the tray menu.
- [x] **HiDPI 3D Kraft-Cardboard Open-Box Icons:** Pure-Rust `4×4`-supersampled `32×32` and `64×64` `ARGB32` 3D isometric open-box icons in a warm kraft-cardboard brown palette (distinct from blue/white cloud icons) with state-specific vector badges (`✓`, `⇄`, `‖`, `+`, `!`), unified across the system tray, `openboxsync-ui` window icon, and embedded `openboxsync.svg` launcher icon.

---

## Previous Milestone — `v0.3.0` (Online-Only Virtual Filesystem & File Manager Badges)

### 1. Pure-Rust `/dev/fuse` `OnlineOnly` Sync Mode
- [x] `OnlineOnly` sync mode alongside `ActiveTwoWay` and `LowFreqClone` using native Rust `/dev/fuse` + `fusermount3` without dynamically linking `libfuse3.so` (preserving the strict zero-bloat daemon link gate).
- [x] Accurate cloud `st_size` with `st_blocks = 0` when unhydrated (`0 B` local disk usage at rest), cache-budget `statfs`, and lazy `readdir`/`lookup` backed by a bounded in-memory TTL/LRU metadata cache (`<= 50,000` entries) invalidated live by `/2.0/events` (zero unpinned SQLite bloat).
- [x] Safe dirty-checked transitions between `ActiveTwoWay`/`LowFreqClone` and `OnlineOnly` plus per-file and subtree `PinnedOffline` (*Always Keep Offline*) overrides via `--ui`, CLI (`pin` / `unpin`), and `user.openboxsync.pin` extended attributes.

### 2. Configurable Zero-At-Rest Hydration Cache
- [x] Fixed-size (`4 MiB`) HTTP `Range` + `If-Range` read-block LRU cache (`HydrationCacheManager`) bounded by **Max Cache Size** (`max_cache_bytes`), enabling seamless streaming of multi-gigabyte files larger than the cache cap with zero unpinned SQLite bloat.
- [x] Configurable **Idle Clean-Up Timeout** (`idle_evict_secs`) and **Cache Location** (defaulting to `<state_root>/hydration-cache/`, forbidden inside sync roots), sweeping closed, clean, unpinned blocks back to **`0 bytes` when idle** while strictly locking dirty (`PendingUpload`) edits and `PinnedOffline` overrides against eviction until Box confirms upload.
- [x] Interactive `--ui` and CLI hydration cache & pin controls (*Max Cache Size*, *Idle Clean-Up Timeout*, *Cache Location* picker, *Keep Offline* / *Make Online-Only*, live usage meter, and *Empty Cache Now*).

### 3. Linux Desktop, Editor & Anti-Storm Guardrails
- [x] Background desktop thumbnailer and search indexer download-storm protection via caller-PID checks (`/proc/<pid>/comm`) and virtual `.noindex` / `user.xdg.robots.index="false"` hints on unpinned files above a configurable size threshold.
- [x] Editor atomic-save preservation (`rename(tmp, target)`) mapped to in-place Box file version uploads (retaining `box_file_id`, version history, and shared links) while keeping temp/lock files strictly in local scratch storage.
- [x] Automatic `fusermount3 -uz` cleanup of stale `ENOTCONN` `fuse.openboxsync` mounts on startup and shutdown without triggering false missing-drive recovery locks.

### 4. Opt-In Cross-Desktop File & Directory Badges
- [x] Recursive directory status roll-up (`Syncing` > `Error` > `PartialOffline` / `Offline` > `OnlineOnly`) surfaced inside `openboxsync --ui --folders`, over Unix IPC (`query_path_badges` / `query-badges`), and via `user.openboxsync.status` FUSE extended attributes.
- [x] Strictly opt-in, cleanly removable host file-manager integrations (`openboxsync badges install | uninstall | status` and GUI toggle) for **KDE Plasma 6 Dolphin** (`KF6` `KOverlayIconPlugin` + KDE Service Menu) and **GNOME Files (`Nautilus`), Cinnamon (`Nemo`), MATE (`Caja`), and XFCE (`Thunar`)**.
- [x] AppImage bundling of optional file-manager integration assets (`openboxsync-dolphin-badges.so` + Python/GIO extension), user documentation, and live KDE Plasma 6 Dolphin verification.

---

## Previous Milestone — `v0.2.0`

- [x] **Portable & Standard Linux State Modes:** `.AppImage.home/` zero-host-footprint portable mode and `~/.local/share/openboxsync` XDG mode, with `/etc/passwd` real-home resolution and host subprocess environment sanitization.
- [x] **Split-Process Zero-GUI-Bloat Architecture:** Headless `tokio` daemon + pure-Rust `ksni` `StatusNotifierItem` tray (~13 MB idle RSS, `readelf`/`ldd` link-gated) paired with an on-demand `eframe`/`egui` `--ui` helper (`--setup`, `--folders`, `--conflicts`, `--recovery`, and pure-`egui` directory picker).
- [x] **Guided BYOA OAuth 2.0 & `@box/cli` Bridge:** Standard Box, GovCloud (`*.box-gov.com`), and Custom endpoint presets, loopback diagnostics, plain-English error guidance, and streamed `@box/cli` login with browser isolation.
- [x] **500K-Scale Selective Sync & Delta Engine:** Self-cleaning WAL SQLite (`auto_vacuum = INCREMENTAL`), `ActiveTwoWay` (`inotify` + `/2.0/events`) and `LowFreqClone` (24h scan) modes, `< 20 MB` / `>= 20 MB` two-lane queue, `/upload_sessions/{id}/plan` server-side chunk reuse, and HTTP `Range` + `If-Range` resumable `.boxpart` downloads.
- [x] **Safety, Shared-Folder & Multi-Filesystem Hardening:** `/etc/machine-id` + mount + `.openboxsync-root` UUID validation, `> 50` delete circuit breaker, `< 500 MB` / `>= 500 MB` conflict handling, non-destructive `403` read-only local copy preservation, fail-fast `413`/`507` quota handling, case-collision pre-checks, `exFAT`/`NTFS` secondary drive support, and pan-Unicode / RTL BiDi UI rendering.
- [x] **Multi-Arch Packaging & CI:** Ubuntu 22.04 LTS (`glibc >= 2.35`) `x86_64` and `aarch64` Type-2 `.AppImage` builds with automated `QEMU` smoke verification and SHA-256 release checksums.

---

## Upcoming & In-Progress (`v0.6+`)

- [x] **Cross-Platform Core Abstraction & Windows Two-Way Sync:** Isolated OS-specific primitives behind platform seams (`run.sock` vs current-user-DACL Windows Named Pipes, `getpwuid_r` vs Known Folders + portable `<exe>.home\`, `/etc/machine-id` vs `MachineGuid`, `chmod 0600` vs NTFS owner-only ACLs + DPAPI token protection, `.desktop` vs `HKCU\...\Run` autostart, `ksni`/`zbus` vs Win32 `Shell_NotifyIconW` tray + Toast notifications, and `/proc/self/mountinfo` vs `WM_DEVICECHANGE` volume monitoring), hardened Windows sync safety (strict `/` SQLite `rel_path`s, `\\?\` extended-length paths, reserved/forbidden filename validation, mandatory file-lock retries, and NTFS file-index move detection), and added a `windows-latest` CI gate.
- [ ] **Windows Native `OnlineOnly` (`CfApi`), Explorer Badges & Windows Packaging (`v0.6.x`):** Built-in Windows Cloud Files API (`CfApi` / `cldapi.dll`) virtual placeholders, Explorer cloud badges/menus, and `OpenBoxSync-windows-x86_64.zip` release packaging.
- [ ] **Real-Hardware ARM64 (`aarch64`) Validation:** Community testing and polish on Raspberry Pi, Asahi Linux, and ARM64 laptops/SBCs.
- [ ] Community compatibility feedback & distro-specific polish for GNOME Files (`Nautilus`), Cinnamon (`Nemo`), MATE (`Caja`), and XFCE (`Thunar`) emblem/context-menu extensions.
