# OpenBoxSync Architecture & Safety Invariants

[← Back to README](README.md) · [Installation](docs/INSTALLATION.md) · [Online-Only & Badges](docs/ONLINE-ONLY-AND-BADGES.md) · [Building](docs/BUILDING.md) · [Roadmap](ROADMAP.md)

> **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** under `AGPL-3.0-or-later` (see [`LICENSE`](LICENSE)).

This document describes the process architecture, storage layout, reconciliation rules, and non-negotiable safety invariants enforced across the **OpenBoxSync** workspace.

---

## 1. Crate & Process Topology

OpenBoxSync uses a strict split-process design so that background syncing never keeps GUI, windowing, or GPU driver libraries resident in memory:

```text
+-------------------------------------------------------------------+
| OpenBoxSync-<arch>.AppImage                                       |
|                                                                   |
|  Default / CLI Mode               On-Demand GUI Mode (--ui)       |
|  +----------------------------+   +----------------------------+  |
|  | openboxsync (daemon + CLI) |<->| openboxsync-ui (eframe)    |  |
|  | - tokio HTTP/2 + rustls    |   | - Setup & BYOA OAuth       |  |
|  | - pure-Rust /dev/fuse      |   | - Selective Sync & Pin UI  |  |
|  | - chunked hydration cache  |   | - Cache & Badges settings  |  |
|  | - ksni StatusNotifierItem  |   | - Conflict & Recovery UI   |  |
|  | - notify (inotify)         |   | - Pure-egui dir picker     |  |
|  | - SQLite WAL state store   |   +----------------------------+  |
|  +----------------------------+                                   |
|        Unix IPC: <state_root>/run.sock (0600)                     |
|            ^                                                      |
|            | (strictly opt-in host badge plugins)                 |
|  [Dolphin KF6 .so / Nautilus-Nemo-Caja Python / Thunar GIO]       |
+-------------------------------------------------------------------+
```

### Workspace Crates

- **`crates/openboxsync-core`** — Path and real-home resolution, host subprocess environment sanitization, shared FreeDesktop `.desktop` / shell / URI argument formatting (`desktop_args`), modular self-cleaning WAL SQLite state store (`db/{schema,tracked,ignore,hydration,alerts,config_snapshot}`) with versioned non-secret `AppConfigSnapshot` export/apply, startup health & unclean-shutdown integrity validator, authentication providers (`NativeOAuth2Provider`, `CcgAuthProvider`, `JwtAuthProvider`, and `BoxCliBridgeProvider`), HTTP/2 Box REST v2.0 client (with cached `dl.boxcloud.com` redirects and RFC-quoted `If-Range`), streaming chunk-delta transfer engine, read-only pre-flight folder adoption scanner & executor (`adopt`), cross-platform virtual-filesystem core (`virtual_fs/{meta_cache,overlay_index,policy,progress}` providing `VirtualFsCore`, `MetadataTable`, `OnlineOverlayIndex`, Linux `/proc` + Windows background-scanner anti-storm classifiers, FreeDesktop `.Trash` short-circuiting, and trailer-seek-safe `HydrationProgressTracker`), zero-at-rest `OnlineOnly` chunked LRU hydration cache (`HydrationCacheManager`), strictly opt-in file-manager badge & unified 6-item menu installer (`badges`), GitHub Release checker & `SHA-256`/ELF/`--smoke-check`-verified `.AppImage` updater with `.prev` rollback (`updater`), modular `O(1)` folder-move-coalescing 3-way & rolling-window streaming backup reconciler (`reconciler/{scanner,planner,executor,backup_chunked,events}`), and two-lane priority queue.
- **`crates/openboxsync-daemon` (`openboxsync`)** — Always-on headless `tokio` daemon (`daemon/{lifecycle,scheduler,events,badges,ipc_handlers,alerts}`), durable SQLite-backed preemptive `OperationCoordinator` (`ops`), modular pure-Rust `/dev/fuse` `OnlineOnly` virtual filesystem (`fuse_mount/{protocol,ops,manager}` layered atop `openboxsync_core::virtual_fs`, featuring `FUSE_READDIRPLUS`, bounded kernel positive & negative `nodeid = 0` caching with active `FUSE_NOTIFY_INVAL_INODE`/`FUSE_NOTIFY_INVAL_ENTRY` invalidations, zero-SQLite in-memory `OnlineOverlayIndex`, sequential `4 MiB` read-ahead, real `statvfs`, and `user.openboxsync.status` / `user.openboxsync.pin` extended attributes), recursive folder badge status roll-up, mount-boundary-safe `NonRecursive` `inotify` watcher (with `IN_Q_OVERFLOW` rescan recovery, `max_settle_wait` anti-starvation cap, shallow top-level root scanning, and synchronous pre-write echo suppression), subfolder `OnlineOnly` carve-out & remote-rename auto-healing lifecycle, Unix domain socket / Windows Named Pipe IPC server/client, pure-Rust D-Bus `ksni` tray + watcher probe (`32×32`/`64×64` HiDPI 3D icons with `Status::Passive` auto-tuck and persisted `pin_tray_icon` override), modular quiet replaceable desktop notifications (`notifications/{policy,linux,windows}`), and CLI subcommands (`update`, `unsync`, `cloud-here`, `refresh`, `circuit-breaker`, `adopt`, `badges`, `cache`, etc.).
- **`crates/openboxsync-ui` (`openboxsync-ui`)** — Single-instance, short-lived `eframe`/`egui` (`glow` on Wayland/X11) helper invoked on demand (`--setup`, `--folders`, `--adopt`, `--cloud-here`, `--conflicts`, `--recovery`), featuring advisory-lock window activation & seamless post-upgrade UI relaunch handoff, offline `StateStore` ignore-rule fallback across daemon restart gaps, the unified **My Folders** mount-point tree, **"Unsynced Box Folders Here"** selective-sync modal, 3-step In-Place Folder Adoption Wizard, subfolder `Online-Only (0 B)` / `Restore Local Sync` / `Rename / Move` / `Stop Syncing` confirmation controls, Pin/Unpin actions, inline status badges, Bulk Deletion Review & shared-item `403` move-rejection callouts, **Software Updates** (**Upgrade & Restart**), **Desktop Notification Mode** & Hydration Cache & File Manager Badges configuration, embedded pan-Unicode/RTL BiDi display support, and non-blocking async fallback directory picker. Terminates completely when the window closes.
- **`integrations/`** — Strictly opt-in, cleanly removable host file-manager plugins and helpers (`integrations/dolphin-badges/` `KF6` `KOverlayIconPlugin` CMake subproject + KDE Service Menu, and `integrations/filemanager-python/openboxsync_badges.py` stdlib socket client for `Nautilus`, `Nemo`, `Caja`, `gio` emblems, and `Thunar` custom actions).

### Zero-Bloat Daemon Link Gate

`scripts/build-appimage.sh` enforces via `readelf -d` (and native `ldd`) that `openboxsync` links strictly minimal `glibc` runtime libraries (`libc`, `libm`, `libgcc_s`, `ld-linux`). Linking Wayland, X11, OpenGL/EGL, Vulkan, GTK, Qt, `libdbus`, OpenSSL, or `libfuse` into `openboxsync` fails the build immediately.

---

## 2. State Isolation & Real-Home Resolution

1. **State Directory (`<state_root>`, `0700`):**
   - Resolved in priority order: `--home <DIR>` -> `OPENBOXSYNC_HOME` -> legacy `BOXSYNC_HOME` -> portable `<AppImageName>.home/` (when present beside the `.AppImage`, which AppImage's Type-2 runtime mounts as `$HOME`) -> standard XDG `~/.local/share/openboxsync/`.
   - Stores 100% of configuration, OAuth/CLI credentials (`auth/`, `0700` dir / `0600` files), SQLite database (`state.sqlite`, `0600`), Unix IPC socket (`run.sock`, `0600`), temporary files (`tmp/`, `0700`), and rotating logs (`logs/openboxsync.log` + `.1`, capped at `2 × 5 MB`).
2. **Real OS User Home (`/etc/passwd` `getpwuid_r`):**
   - Because AppImage portable mode overrides `$HOME` to `<AppImageName>.home/`, `RealUserHome::resolve()` queries `/etc/passwd` directly via `libc::getpwuid_r` instead of reading `$HOME`.
   - Used for suggesting default `~/Box` sync paths, managing strictly opt-in `~/.config/autostart/openboxsync.desktop` and `~/.local/share/applications/openboxsync.desktop` entries, discovering host user fonts, and sanitizing external desktop subprocess environments.
3. **Host Subprocess Sanitization (`sanitize_host_command_env`):**
   - Before spawning any external host desktop tool (`xdg-open`, `kdialog`, `zenity`, including browser opens triggered by `@box/cli`), OpenBoxSync restores `HOME` to `RealUserHome`, strips `APPDIR`, `APPIMAGE`, `OWD`, `ARGV0`, and `LD_LIBRARY_PATH`, and cleans `.AppImage.home`-pointed `XDG_*` variables so user browsers never open empty profiles or write caches inside `<state_root>`.

---

## 3. Authentication & Endpoint Architecture

- **Zero Maintainer Auth Servers:** Credentials and single-use rotating Box `refresh_token` values are stored locally (`0600`) and guarded by a single-flight async refresh mutex. `Debug` formatters and error messages redact `client_secret`, `access_token`, `refresh_token`, and `Bearer` headers.
- **Providers & Cloud Presets:**
  - `NativeOAuth2Provider`: Loopback `127.0.0.1` Authorization Code + manual SSH copy-paste (`--manual-code` / `--auth-code`) + `client_secret` + cryptographic CSRF `state` verification with configurable timeout and instant cancellation.
  - `CcgAuthProvider` & `JwtAuthProvider`: Native pure-Rust unattended Box Server Authentication supporting Client Credentials Grant (`enterprise` or `user` subject) and JWT assertions (`RS256`, `RS384`, `RS512`, `ES256`, including PBES2-PBKDF2-AES-CBC encrypted PKCS#8 `boxAppSettings` JSON import into `0600` `<state_root>/auth/`) with single-flight token refresh and optional `As-User` header impersonation.
  - `BoxCliBridgeProvider`: Isolated `@box/cli` (`>= 4.6.0`, tested through `4.10.1`) subprocess adapter that pins `HOME`/`XDG_*` inside `<state_root>`, strips `DBUS_SESSION_BUS_ADDRESS` and `GNOME_KEYRING_CONTROL` so `@box/cli >= 4.9.0` (`@github/keytar`) keeps tokens strictly inside `<state_root>/.box/`, serializes concurrent CLI calls via `<state_root>/tmp/box-cli.lock`, auto-selects a free loopback port from `[3000, 3001, 4000, 5000, 8080]`, verifies post-login identity via `box users:get me --json`, and routes browser opens through `open_url_on_host` under `RealUserHome`.
  - Cloud presets support **Standard Box** (`api.box.com` / `upload.box.com`), **Box GovCloud** (`*.box-gov.com`), and validated custom enterprise endpoints.

---

## 4. SQLite Anti-Bloat Schema & Selective Sync

1. **Zero Unselected Metadata in SQLite:**
   - Unselected remote Box folders and files are never persisted in SQLite. The Folder Selector UI queries `GET /2.0/folders/{id}/items` lazily on expand and frees memory on exit.
2. **Self-Cleaning WAL Configuration:**
   - Every connection enforces `PRAGMA journal_mode = WAL`, `synchronous = NORMAL`, `temp_store = MEMORY`, `foreign_keys = ON`, `auto_vacuum = INCREMENTAL`, and `wal_autocheckpoint = 1000`.
   - `activity_log` is capped at 1,000 rows via an `AFTER INSERT` SQLite ring-buffer trigger (`trg_activity_log_cap`).
   - Strict folder/root deselection checks for unsynced local edits first, unlinks clean local copies directly from disk, leaves Box untouched, deletes tracking rows, and runs `PRAGMA incremental_vacuum` followed by `PRAGMA wal_checkpoint(TRUNCATE)`.
3. **Sync Modes, Subfolder `Online-Only` Carve-Outs & Incremental Reconciliation:**
   - **`ActiveTwoWay`:** Mount-boundary-safe per-directory `NonRecursive` `inotify` watches (explicitly skipping `ExclusionRule` prefixes and virtual `fuse.*` mountpoints while dynamically attaching watches to newly created real subdirectories, separating fast non-recursive shallow top-level root diffs from deep scans, suppressing self-echoes before daemon local writes/rollbacks, and coalescing renamed/moved folder subtrees into a single `PUT /2.0/folders/{box_id}` call + indexed SQLite prefix rewrite across both POSIX `(dev, ino)` and non-POSIX `(size, sha1)` filesystems) paired with lossless batched `/2.0/events` stream reconciliation.
   - **`LowFreqClone`:** Live remote `/2.0/events` updates with zero `inotify` watches; local disk is scanned on a configurable schedule (`--low-freq-interval-secs`, default 24 hours) or manual `scan` / *Sync Now*.
   - **`BackupUploadOnly`, Isolated `--system` Service Mode & Disaster-Recovery Restore:** Strictly one-way (`local -> Box`) read-only backup mode using zero `inotify` watches, zero remote `/2.0/events` polling, and detached safety markers inside `<state_root>/backup-markers/<uuid>.json` (`0600`). Reconciler and startup validators guarantee **zero** local writes, downloads, overwrites, renames, `chmod`s, `.boxpart` sweeps, or deselection `unlink`s inside backed-up directories (safe on `0555` read-only mounts and `ProtectHome=read-only` systemd sandboxes). Large `BackupUploadOnly` volumes (on both initial and subsequent scheduled scans, including single-folder and flat zero-subdirectory roots) use an adaptive recursive subtree splitter and `O(window)` (`4,096`-item) keyset rolling-window engine backed by lean SQLite v3 partial indexes (`idx_tracked_items_parent_v3`, `idx_tracked_items_root_folders`), persisting per-unit, per-directory, and mid-directory file-cursor checkpoints in SQLite `meta` (`backup_scan_checkpoint:<root_id>`), enforcing a cumulative `> 50` mass-delete circuit breaker across rolling windows, and committing completed uploads in batched WAL transactions while `mimalloc` + periodic heap trimming keep steady-state daemon RSS flat; multi-root backups prioritize small critical roots (like `/etc`, probed up to `10,000` entries) ahead of multi-terabyte volumes (configurable via `roots set-priority`). In `--system` mode (`/var/lib/openboxsync`, `0755` root), `auth/`, `logs/`, `tmp/`, `backup-markers/` (`0700`), `state.sqlite*` (`0600`), and `run.sock` (`0600`) stay private to the `openboxsync` service user (`AmbientCapabilities=CAP_DAC_READ_SEARCH`, `Nice=10`, `IOSchedulingClass=idle`, `MALLOC_ARENA_MAX=2`), while strictly path-free live progress and Box API telemetry export to `public-status.json` (`0644`). For crash recovery, `openboxsync restore` performs one-way, SHA-1-verified, resumable Box-to-disk restores (including targeted `--prefix` and read-only `--verify-only` audits) without writing to Box or the daemon database.
   - **`OnlineOnly` Virtual FUSE Mount & Zero-At-Rest Hydration Cache:** Selected `OnlineOnly` folders mount via pure-Rust async `/dev/fuse` + `fusermount3` (`fuse.openboxsync`, zero `libfuse` C library links and excluded from `inotify`) backed by `FUSE_READDIRPLUS`, bounded kernel positive & negative (`nodeid = 0`) dentry caching (`FOPEN_CACHE_DIR` + active `/dev/fuse` `FUSE_NOTIFY_INVAL_INODE` & `FUSE_NOTIFY_INVAL_ENTRY` invalidations so `.Trash`/`.Trash-<uid>` probes and cached folder re-opens complete in microseconds with zero Box API calls), warm root preloading with stale-while-revalidate refreshes, an in-memory `OnlineOverlayIndex` (eliminating per-`stat` SQLite queries on the FUSE hot path), and a bounded `<= 50,000`-inode LRU/TTL metadata cache invalidated live by `/2.0/events`. Unpinned clean remote items report cloud `st_size` with `st_blocks = 0` (`0 B` local disk usage at rest), real backing filesystem `statvfs` free space, non-executable regular-file `FUSE_ACCESS` permissions, and zero virtual `listxattr` noise (preserving `cp -a` / `rsync -X` compatibility while still answering explicit `getxattr` queries). `HydrationCacheManager` streams fixed `4 MiB` HTTP `Range` + RFC-quoted `If-Range` read blocks with sequential read-ahead and cached `dl.boxcloud.com` redirect URLs inside a bounded `max_cache_bytes` LRU pool (`O(1)` per-file clean-byte accounting, sweeping closed clean blocks to `0 bytes` after `idle_evict_secs`), while SQLite persists only `pinned_items` and copy-on-write `dirty_staging_files` (tracking genuine `written` mutations so view-only `O_RDWR` opens in LibreOffice/Okular upload zero duplicate versions, with fast `250 ms` inline final-FD flush + background handoff and per-request `FUSE_INTERRUPT` cancellation).
   - **Subfolder `OnlineOnly` Carve-Outs & Multi-Root Safety:** Individual subfolders inside an `ActiveTwoWay` or `LowFreqClone` root can be carved out into nested `0 B` `OnlineOnly` `/dev/fuse` mounts (registering paired `BoxItemId` + `RelPath` parent exclusions, pre-checking zero dirty/ignored edits, dehydrating clean copies, and leaving sibling folders natively offline on disk). Disk-vs-disk and FUSE-vs-FUSE overlaps remain strictly forbidden; parent moves and deselections unmount nested `OnlineOnly` children deepest-first before touching disk; and `rename-root` plus live `/2.0/events` auto-healing atomically unmount, relocate, update exclusions, and remount `OnlineOnly` folders cleanly (never unlinking across FUSE mount boundaries).
   - **In-Place Folder Adoption (`adopt`):** Connects pre-existing populated local directories via a strictly read-only pre-flight dry-run (`AdoptionScanner`) using size-gated SHA-1 matching to pair unchanged, case-renamed (via two-step case-insensitive-safe temp renames), and moved files with `0 B` transfer. Smart recommendations enforce `±2s` timestamp tolerance, a `0 B` truncation guard, and `> 80%` bulk copy (`cp -r`) timestamp-reset anomaly detection; partial execution failures keep `sync_roots.enabled = false` until every step completes; and `DeleteLocal` preserves hidden `.boxignore`d files while `DeleteFromBox` enforces the `> 50` explicit confirmation gate.
   - **Layered Ignore Rules, Zero-Crawl Untracking & Noisy Folder Advisor (`ignore`):** Evaluates ignore rules consistently across disk sync (`ActiveTwoWay` / `LowFreqClone`), `AdoptionScanner`, and `OnlineOnly` `/dev/fuse` mounts in deterministic precedence: **Protected Built-in Safety Ignores** (`.openboxsync-root`, `.boxsync-root`, `*.boxpart`, `.obs-case-tmp-*`, `.obs-adopt-dl-*`, `.noindex`, OS/editor lock clutter — never disableable or negatable) -> **Toggleable Global Preset Packs** -> **User Global Patterns** (`global_ignore_rules`) -> **Per-Root Glob Rules** (`ExclusionRuleType::Glob`) -> **`.boxignore` files** (including `!negation` keep overrides). Adding or tightening rules (via GUI/CLI or `.boxignore` edits) untracks newly ignored SQLite rows non-destructively (`PRAGMA incremental_vacuum`) and detaches `inotify` directory watches with **`0` Box `DELETE` or `GET /2.0/folders/*/items` calls** and **`0` local file deletions**, while relaxing rules reconciles only newly un-ignored prefixes. `StateStore::analyze_noisy_folders` scans indexed `tracked_items` in `< 50 ms` (`0` disk `stat`s, `0` API calls) to surface heavy, high-file-count, or build/cache folders for 1-click ignore or `OnlineOnly` conversion.

---

## 5. Streaming Transfers & Two-Lane Queue

- **Two-Lane Priority Executor:** Separates `< 20 MB` transfers (concurrent Fast Lane) from `>= 20 MB` chunked transfers (bounded Heavy Lane) using lazy on-demand future construction (`execute_all_lazy_streaming_cancellable`, keeping million-file queues under bounded active `JoinSet` windows without pre-allocating per-file futures) and cooperative `CancelSignal` cancellation across pause and permit waits so shutdown never deadlocks while paused.
- **Actor-Wide `429 Retry-After` Isolation, Learned Adaptive Upload-Write Pacing & Write Reconciliation:** `BoxApiClient` isolates `UploadWrite` (`POST .../files/content`, `.../upload_sessions`, `.../commit`) rate-limit cooldowns and learned-floor adaptive slot pacing from `General` (chunked `PUT` part transfers, folder creation, metadata, downloads, and FUSE hydration), wires cooperative shutdown cancellation across cooldown/retry/HTTP waits, pairs with a live `Notify`-woken GCRA `BandwidthLimiter` and atomic API call/retry telemetry, enables HTTP/2 adaptive flow-control windows + `TCP_NODELAY`, enforces explicit connect/request timeouts, captures Box `request_id` (`box-request-id` / JSON body) with strict token and URL redaction, keeps multipart `attributes` strictly before `file` with ASCII-sanitized `Content-Disposition` headers and exact UTF-8 JSON names (`<= 255` characters), and reconciles ambiguous timeout/`5xx` retries against Box before failing on `409 item_name_in_use`.
- **Single-Pass Overlapped Streaming, Hardware SHA-1/SHA-512 & Page-Cache-Clean Chunked Uploads (`>= 20 MB`):** Brand-new large files read sequentially from disk once on a dedicated producer thread (overlapped with HTTPS chunk uploads via a bounded channel) while computing hardware-accelerated `ring::digest` `SHA-1` on the fly, guarding against mid-upload mutations via `fstat`, and advising Linux `posix_fadvise(POSIX_FADV_SEQUENTIAL | POSIX_FADV_DONTNEED)` so multi-terabyte backups keep kernel page cache flat within a `<= 32 MiB` in-flight byte budget; updates to existing files and interrupted resumes use `POST /files/upload_sessions/{id}/plan` (`SHA-1` + `SHA-512`) to reuse unchanged parts already on Box, upload only missed parts via `PUT` `Content-Range`, and commit with `Digest` + `If-Match: <etag>` (`202 Accepted` polling).
- **Resumable Downloads:** Streams to sibling `.boxpart` files (with deterministic hash-capped `.obs-part-<16hex>.boxpart` fallback when filenames approach the 255-byte filesystem component limit), automatically retries mid-stream TCP disconnects via HTTP `Range` + `If-Range` resume, hashes fresh streams inline (`SHA-1`) while verifying byte length, applies remote `content_modified_at` timestamps prior to atomic `rename()`, and sweeps stale `.boxpart` leftovers (`> 24h`) on startup.

---

## 6. Data, Deletion, Permission & Filesystem Guardrails

1. **Startup & Pre-Delete Verification:**
   - Before sync workers start (and before remote deletions execute), OpenBoxSync verifies `/etc/machine-id`, mount presence via `/proc/self/mountinfo`, and per-root `.openboxsync-root` (or legacy `.boxsync-root`) UUID markers. Missing mounts, missing/mismatched markers, or machine-ID changes lock the daemon into `PausedNeedsRecovery`.
2. **Mass-Delete Circuit Breaker & Direct Unlink:**
   - Deleting `> 50` local files in a single reconciliation batch trips a circuit breaker that pauses syncing and alerts the user.
   - Remote Box deletions `unlink` clean synced files directly on Linux (never moving files into `.AppImage.home/.local/share/Trash`).
3. **Conflicts (`< 500 MB` vs `>= 500 MB`):**
   - Simultaneous edits on files `< 500 MB` preserve both versions automatically using collision-safe `<stem> (conflicted copy YYYY-MM-DD <host>[ N]).<ext>` naming; files `>= 500 MB` pause as `ConflictPendingUser` for explicit user choice (*Keep Local*, *Keep Box*, or *Keep Both*).
4. **Read-Only (`403`), Plan/Quota (`413`/`507`) & Case-Collision Protection:**
   - Permanent HTTP `403`, `409`, `412`, `413`, and `507` responses fail fast with zero retries.
   - Local edits to tracked files in `403` read-only shared folders are preserved locally as `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>` while Box's authoritative copy is restored; rejected moves of collaborated/read-only items (`HTTP 403`) roll back cleanly, notify the user immediately, and offer a 1-click personal copy in the destination folder; rejected uploads are signature-tracked (`size:mtime_ns:reason`) so subsequent scans do not loop until the file changes.
   - Case-only sibling filename collisions on Linux case-sensitive filesystems are detected prior to upload, keeping tracked Box items authoritative and logging clear warnings.
5. **Non-POSIX Secondary Drives (`exFAT`, `NTFS`, `FUSE`, `CIFS`):**
   - `MountTable` inspects filesystem types in `/proc/self/mountinfo`, tolerating `EPERM`/`EOPNOTSUPP` on `chmod` outside `<state_root>` and disabling volatile synthetic `(dev, ino)` assumptions in favor of `(size, sha1)` move matching.
6. **`OnlineOnly` Anti-Storm, Atomic-Save & Orphan-Mount Guardrails:**
   - Caller-PID `/proc/<pid>/comm` + `/proc/<pid>/cmdline` checks (plus virtual `.noindex` and `user.xdg.robots.index="false"` hints) block background desktop thumbnailers and search indexers (`kioworker` running `thumbnail.so`, `kio_thumbnail`, `baloo_file_extractor`, `tumblerd`, `tracker-extract-3`, `localsearch-extractor`, `ffmpegthumbnailer`, `updatedb`, `plocate`) from hydrating unpinned files above `thumbnailer_guard_bytes`, while permitting explicit user `kioworker` `kio_file.so` copy/move operations in Dolphin.
   - Editor temp/lock files live strictly in `<cache_dir>/scratch/`, and `rename(tmp, existing_file)` maps to an in-place version upload on the target's `box_file_id` (preserving Box file ID, version history, and shared links).
   - Startup and shutdown run sanitized `fusermount3 -uz` cleanup on orphaned `ENOTCONN` `fuse.openboxsync` mounts while resolving underlying physical mounts so unmounting FUSE never triggers false missing-drive recovery locks.

---

## 7. Opt-In Cross-Desktop File & Directory Badges

1. **Recursive Status Roll-Up Precedence & Batched Evaluation:**
   - File and folder badge queries (`QueryPathBadges` over `run.sock`, capped at 512 paths per batch, plus `user.openboxsync.status` and `user.openboxsync.pin` extended attributes on `OnlineOnly` mounts) evaluate both `OnlineOnly` and `ActiveTwoWay` / `LowFreqClone` roots using deterministic roll-up precedence: `Syncing` > `Error` > `PartialOffline` (mixed `Offline` + `OnlineOnly` children) / `Offline` > `OnlineOnly`.
   - Disk-root badge batches run inside a single SQLite mutex snapshot per root paired with in-memory `inotify` pending-dirty prefix tracking (zero per-child disk `stat` walks on actively watched `ActiveTwoWay` roots) and abort immediately if a client socket disconnects mid-request.
2. **Strictly Opt-In & Zero-Leftover Uninstall:**
   - Nothing is written to file-manager plugin directories unless the user explicitly enables badges (`openboxsync badges install` or the `--ui` toggle). When enabled, daemon startup refreshes installed badge plugins and SVG emblems automatically whenever the executable path, socket path, or application version changes.
   - **KDE Plasma 6 Dolphin:** Uses a C++17 `KF6` `KOverlayIconPlugin` (`openboxsync-dolphin-badges.so`) that batches non-blocking `query_path_badges` socket calls on a background worker thread (tracking `badge_epoch` invalidations + D-Bus `org.kde.KDirNotify` refreshes, polling live updates strictly for in-flight `syncing` items so idle CPU stays at `0%`, and falling back to `lgetxattr`) alongside an executable 6-item KDE Service Menu (`~/.local/share/kio/servicemenus/openboxsync.desktop`).
   - **GNOME Files (`Nautilus`), Cinnamon (`Nemo`), MATE (`Caja`) & XFCE (`Thunar`):** Uses a stdlib-only Python client (`openboxsync_badges.py`) implementing GObject `InfoProvider` (including `cancel_update`) + unified 6-item `MenuProvider`, non-destructive `gio` `metadata::emblems` merging (preserving user-assigned emblems), and reversible XML-id-tagged 6-item `<action>` blocks in `~/.config/Thunar/uca.xml` (preserving any pre-existing user custom actions).
   - `openboxsync badges uninstall` removes 100% of managed plugins, emblems, Python `__pycache__` artifacts, `QT_PLUGIN_PATH` user environment snippets, and empty directories created inside `RealUserHome`.

---

## 8. Cross-Platform Core Abstraction & Windows Two-Way Sync

OpenBoxSync isolates all OS-specific primitives behind `openboxsync-core::platform` and daemon platform modules while keeping 100% of sync reconciliation, delta transfers, SQLite state management, and `openboxsync-ui` shared across operating systems (and keeping Linux's minimal `glibc`-only zero-GUI/zero-`libfuse` daemon link gate unchanged):

- **IPC:** `0600` Unix domain socket (`<state_root>/run.sock`) on Unix vs current-user-DACL Windows Named Pipes (`\\.\pipe\openboxsync-<hash>`) with `ERROR_PIPE_BUSY` retry on Windows.
- **Paths, Portable Isolation & Security:** `/etc/passwd` (`getpwuid_r`) + `.AppImage.home` + `0700`/`0600` on Unix vs Win32 Known Folders (`FOLDERID_Profile` / `%LOCALAPPDATA%\OpenBoxSync`) + portable `<exe>.home\` + NTFS owner-only DACLs + optional DPAPI (`CryptProtectData`) token protection on Windows.
- **Machine Identity, Autostart & Volume Monitoring:** `/etc/machine-id`, `.desktop` autostart, and `/proc/self/mountinfo` `POLLPRI` on Linux vs `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, and `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL` / `DBT_DEVICEREMOVECOMPLETE`) + `FindFirstVolumeW`/`GetLogicalDriveStringsW` volume enumeration (covering local partitions, VeraCrypt volumes, `subst`, and SMB mapped drives) on Windows.
- **Desktop Integration:** `xdg-open`/`kdialog`/`zenity`, `ksni`/`zbus` tray, and FreeDesktop notifications on Linux vs `ShellExecuteW`, native Windows folder dialog, Win32 `Shell_NotifyIconW` tray, and Windows Toast notifications on Windows.
- **Windows Filesystem & Sync Safety:** Strict `/` normalization for all SQLite `rel_path` entries, lexically collapsed `\\?\` / `\\?\UNC\` extended-length path prefixing beyond 240 characters, validation & non-fatal `activity_log` skipping of Box names violating Windows rules (reserved device names `CON`/`PRN`/`AUX`/`NUL`/`COM1`–`LPT9`, forbidden characters `<>:"|?*`, trailing dots/spaces), bounded backoff retries around Windows mandatory file locks (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`), single-root recursive `ReadDirectoryChangesW` watching (avoiding child-directory sharing locks), and native NTFS/ReFS `(dwVolumeSerialNumber, nFileIndex)` move tracking via zero-access `GetFileInformationByHandle`.

---

## 9. Modularity & Whole-System Evolution Discipline

OpenBoxSync is engineered to stay lean, fast, and maintainable as new capabilities arrive rather than accumulating bolt-on patches:

- **Shared Abstractions Over Special Cases:** Cross-cutting concerns are unified behind clean shared components — such as a single in-memory overlay index serving both virtual filesystem `stat`/`READDIRPLUS` and file-manager badges, a unified notification policy/slot layer across desktop platforms and email alerts, a shared virtual-filesystem core beneath Linux `/dev/fuse` and Windows `CfApi`, and composable stream codecs for optional encryption.
- **Progressive Decomposition & Simplification:** As subsystems evolve, large files are refactored into focused, testable submodules with explicit lock orderings and duplicated or obsolete paths are removed rather than worked around.
- **Whole-Program Verification Gates:** Every feature milestone is re-evaluated end-to-end for idle CPU/RAM, responsiveness, SQLite/FD footprint, minimal daemon binary linkage, cross-platform symmetry, and live-churn fault resilience.
