# OpenBoxSync Release Notes

[← Back to README](README.md) · [Roadmap](ROADMAP.md) · [Architecture](ARCHITECTURE.md) · [Installation](docs/INSTALLATION.md)

> **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** under `AGPL-3.0-or-later` (see [`LICENSE`](LICENSE)).

---

## [0.5.23] — 2026-12-14

### Highlights
- **Bounded Clean Shutdown Across Network Drops & Reboots (`box_api.rs`, `daemon/lifecycle.rs`):** Wrapped Box OAuth token refreshes (`access_token` / `force_refresh_if_matches`), HTTP response-body reads (`parse_json_response_cancellable`, error body reads, `202 Accepted` commit polls, and realtime long-poll reads), and ambiguous-write reconciliation guards in `shutdown_cancel` so network teardown during a server reboot or desktop logout never stalls past `systemd`'s `TimeoutStopSec=30s`. Added a `15s` background-task grace deadline (`await_background_tasks_with_grace`) plus bounded FUSE unmount (`10s`) and tray shutdown (`2s`) timeouts inside `DaemonHandle::wait()` so `OnlineOnly` FUSE mounts, `mark_daemon_clean_shutdown`, and `run.sock` cleanup always complete cleanly before `SIGKILL`.
- **Gentler Box Upload-Pacing Upward Probing (`box_api.rs`, `docs/ASSUMPTIONS.md`):** Tuned sustained-quiet downward probing of `upload_write_learned_floor` from `-10%` every `30 min` to `-5%` every `2 hours` so 24/7 bulk backup workloads discover future Box quota increases automatically without avoidable half-hourly `429` pauses.
- **Headless CLI Probe & Desktop Test-Suite Isolation (`box_cli.rs`, `ipc_bridge.rs`, `desktop_launchers_and_menus.rs`):** Isolated short `@box/cli` probe invocations (`--version`, `login --help`, `users:get me`) with the headless browser shim so misconfigured wrapper scripts can never trigger a host desktop URL opener (`xdg-open`/`kde-open`), and isolated live CLI `--notify` menu integration tests from the developer's host D-Bus notification bus.

---

## [0.5.22] — 2026-12-14

### Highlights
- **Persistent Clean Hydration Read-Cache Across Restarts & Async Disk Offload (`hydration.rs`, `tests/hydration_cache.rs`):** Valid clean `<box_file_id>_<etag>_<block_idx>.blk` hydration read-cache blocks now survive daemon restarts and upgrades instead of being wiped at boot (`reconcile_disk_state_on_startup` preserves non-expired blocks using disk `mtime`, enforces `max_cache_bytes` oldest-first, sweeps `.tmp.` / corrupted / expired blocks, and preserves `0 B` idle eviction after `idle_evict_secs`). Offloaded all hydration disk reads/writes, stats, and evictions to `tokio::task::spawn_blocking` and lazily refreshed hit `mtime` (`>= 30 s` interval) off-lock.
- **Dedicated Read-Only SQLite WAL Reader Pool & Linearizable Table Hints (`db/{mod,tracked,ignore,hydration,alerts,tests}.rs`):** Added `2` dedicated `SQLITE_OPEN_READ_ONLY` (`PRAGMA query_only = ON`) WAL connections to file-backed `StateStore`s with non-blocking round-robin selection so interactive UI, badge, conflict, activity, and advisor queries never wait behind active background reconciler write transactions, paired with a lock-free seqlock-generation `AtomicTableNonEmptyHint` preventing stale empty-table short-circuits across concurrent readers and writers.
- **Zero 60-FPS GUI Spinner CPU Drain, Virtualized Lists, Lazy CJK Fonts & Non-Blocking UI Render Thread (`openboxsync-ui/`):** Replaced all 16 continuous 60-FPS `ui.spinner()` widgets with a `3 Hz` (`333 ms`) focused-only `throttled_activity_indicator` (guarded permanently by a source regression test), flattened and virtualized `My Folders`, cloud picker, `Settings` rules/advisor, `Activity Log`, directory picker, and modal scroll lists with `ScrollArea::show_rows` + bounded thread-local `bidi_cached`, deferred multi-megabyte host CJK font loading asynchronously until the first CJK glyph is observed, and eliminated all synchronous `std::fs` calls from the GUI render thread.
- **Instant Non-Blocking `UpdateIgnoreRules`, Multi-Mount `OnlineOnly` Memory Scaling, Tokio Blocking Audit & Box Pacing Self-Adaptation (`daemon/`, `fuse_mount/`, `box_api.rs`):** Executed `IpcRequest::UpdateIgnoreRules` immediately under a dedicated `ignore_mutation_lock` (never waiting behind in-flight `RemoteEventsSync`/`LowFreqScan` batches, deferring heavy untracking asynchronously via `ApplyIgnoreRuleEffects` on `> 50K`-item roots), offloaded remaining daemon IPC/badge/FUSE-rename blocking calls to `spawn_blocking`, scaled default multi-mount `OnlineOnly` metadata caps against a shared `100K`-inode daemon budget (`floor 2K/mount`), shared one compiled global `Arc<IgnoreFilter>` across default `OnlineOnly` mounts, capped concurrent startup warm-root prefetches at `4` permits, and added `30`-minute sustained-quiet upward probing (`-10%`) on `upload_write_learned_floor` so Box quota increases are discovered automatically.
- **Living Platform Assumptions Registry & Standing Performance Regression Budgets (`docs/ASSUMPTIONS.md`, `stress_transfers_and_cache.rs`, `stress_fuse_and_daemon.rs`, `badges_and_cache_ipc.rs`, `ignore_rules_and_advisor.rs`):** Published [`docs/ASSUMPTIONS.md`](docs/ASSUMPTIONS.md) documenting empirical Box API, Linux `/dev/fuse`/desktop, SQLite WAL, and Windows platform assumptions with verification dates and quarterly/pre-release re-check cadences, and locked standing P99 badge latency (`200K` tracked items under active WAL writes), `< 500 ms` `UpdateIgnoreRules` during active sync, redirect-URL API-call (`1` API call per `8` blocks), `0 B` idle cache, `0` leaked FDs, and 6-mount FUSE warm-prefetch / zero-idle-API budgets into the mandatory release gate.

---

## [0.5.21] — 2026-12-14

### Highlights
- **Idle-Evicting Transfer Buffer Pool & Cross-Thread `mimalloc` Purging (`transfers.rs`, `reconciler/mod.rs`, `reconciler/backup_chunked.rs`, `openboxsync-daemon/src/main.rs`):** Tightened the reusable transfer buffer pool ceiling from `24` buffers (`192 MiB`) to `12` buffers / `96 MiB` total capacity, added automatic `30s` idle eviction (`evict_idle_chunk_buffer_pool`) plus immediate pool release the moment `BackupHeavyTransferPipeline` drains to zero active/queued large files inside a long-running streaming unit, and added an epoch-triggered Tokio `on_thread_park` `mi_collect(true)` hook (with `10s` blocking-thread keep-alive) so every runtime worker thread purges retained allocator segments back to the OS instead of only the calling thread.
- **Higher Small-File Upload Concurrency & Single-Hop Blocking Read/SHA-1 (`queue.rs`, `transfers.rs`):** Raised `DEFAULT_FAST_LANE_WORKERS` from `4` to `8` (protected by the existing adaptive `UploadWrite` rate-limit pacer) so multi-megabyte `< 20 MiB` file batches saturate Box's upload throughput ceiling even under `> 1s` round-trip latencies, and consolidated `< 20 MiB` file open, `fstat`, exact-sized buffered read (with pooled buffer reuse for `>= 512 KiB` files and `POSIX_FADV_DONTNEED(0, 0)` cleanup), and SHA-1 hashing into one `spawn_blocking` call (and likewise streamlined `read_file_range`), eliminating per-chunk blocking hops, double copies, `4 MiB -> 8 MiB` `Vec` reallocations, and async-worker SHA-1 stalls.
- **Lower SQLite SSD Write Amplification, Offloaded Batch Commits, Live Mid-Batch `Last Sync` & Quiet Unchanged-Folder Scans (`db/{mod,tracked}.rs`, `reconciler/{executor,backup_chunked}.rs`):** Raised `UPLOAD_DB_BATCH_MAX_ITEMS` (`32 -> 128`), `UPLOAD_DB_BATCH_FLUSH_INTERVAL` (`2s -> 10s`), and `PRAGMA wal_autocheckpoint` (`1000 -> 2500` pages), offloaded upload batch commits off Tokio's async upload loop via a bounded background `spawn_blocking` writer channel, piggybacked throttled `last_sync_at` updates atomically inside `bulk_record_uploaded_items_with_last_sync` (eliminating multi-minute `Last Sync` lag during large small-file batches with zero extra SQLite transactions), batched zero-change top-level backup subtree checkpoints (`<= 64` units / `5s`) to avoid per-folder commit/log storms on unchanged roots, and preserved `active_unit_uploads` monotonically across cooperative backup yields.
- **Automatic Relocated Docker Engine Data-Root Detection (`ignore.rs`, `db/ignore.rs`, `docs/CLI-AND-CONFIG.md`):** Extended opt-in `env_and_system_caches` (`CURRENT_IGNORE_PRESET_GENERATION = "v5"`) with marker-based detection of relocated rootless/rootful Docker Engine `data-root` directories (`engine-id` alongside runtime subdirectories, or `overlay2/` + `image/` + `containers/`, honoring `!dir/` overrides in `.boxignore`) across both live disk scans and one-time checkpoint upgrade untrack sweeps.

---

## [0.5.20] — 2026-12-13

### Highlights
- **Bounded `8 MiB` Chunk Buffer Recycling Pool & `mimalloc` Segment Collection (`transfers.rs`, `reconciler/mod.rs`, `reconciler/backup_chunked.rs`, `openboxsync-daemon/src/main.rs`):** Added a safe zero-copy `Bytes::try_into_mut` buffer pool (`MAX_POOLED_CHUNK_BUFFERS = 24`) across single-pass streaming and multi-part chunked upload workers so concurrent large-file transfers reuse existing `8 MiB` buffers in place without cross-thread page-fault churn, and wired `mimalloc` `mi_collect` (`register_allocator_trim_hook`) alongside glibc `malloc_trim(0)` and `clear_chunk_buffer_pool()` when streaming backup units drain or yield.
- **Accurate Operational Warnings, Live Heavy-Pipeline Batch Counters & `1,024`-Item Subtree Batch Cap (`daemon/lifecycle.rs`, `service.rs`, `reconciler/backup_chunked.rs`):** Prioritized `[read-only]` folder preservation/restoration warnings ahead of recent `rejected_uploads` lines in `DaemonStatus.warnings` so `>= 10` skipped invalid filenames never crowd out read-only warnings, excluded `rejected_uploads` summary lines from `SystemBackupPublicStatus.warnings_count` (eliminating duplicate warning counts below `Skipped Uploads`), added live `(completed/total)` batch progress counters to `BackupHeavyTransferPipeline`, and aligned nested small-subtree classification (`small_subtree_cap`) with `MAX_COALESCED_SMALL_BATCH_ENTRIES = 1_024`.

---

## [0.5.19] — 2026-12-13

### Highlights
- **Expanded Desktop IDE Extension & Electron/Chromium Cache Ignores (`ignore.rs`, `docs/CLI-AND-CONFIG.md`):** Expanded the opt-in `env_and_system_caches` preset (`CURRENT_IGNORE_PRESET_GENERATION = "v4"`, triggering a one-time checkpoint untrack sweep on upgrade) to skip reinstallable desktop IDE extension binary installs (`**/.vscode/extensions/`, `**/.vscode-insiders/extensions/`, `**/.cursor/extensions/`, `**/.windsurf/extensions/`, `**/.antigravity/extensions/`) and `.config` editor/browser caches (`Code`, `Cursor`, `cef_user_data`, `chromium`, `google-chrome` `Cache`/`CachedData`/`CachedExtensionVSIXs`/`Code Cache`/`GPUCache`/`ShaderCache`/`Safe Browsing`/`component_crx_cache`/`logs`), while preserving project `.vscode/*.json` workspace configs, `Code/User/` and `Cursor/User/` settings, and browser bookmarks/profiles.
- **Tighter Flat-Folder Rolling Windows & Post-Window Cooperative Turn Yielding (`reconciler/backup_chunked.rs`):** Capped flat-directory rolling upload windows at `1,024` entries (`MAX_BACKUP_FLAT_DIR_WINDOW_ENTRIES`, matching coalesced small-subtree batches) and added a `BackupYieldProbe` boundary check immediately after single-window split directories complete so flat folders with `1,000–4,096` files yield punctually at 45-minute multi-root rotation boundaries.
- **Live Checkpoint `Last Sync` Refresh, Zero-Gap System Service Restart Status & Atomic-Save `FUSE_RELEASE` Race Fix (`reconciler/backup_chunked.rs`, `daemon/lifecycle.rs`, `cli_headless.rs`, `main.rs`, `fuse_mount/ops.rs`):** Checkpointed backup uploads now refresh persisted `last_sync_at` continuously mid-turn (`30s` throttle), `--system` daemons write an immediate boot `public-status.json` carrying the new PID as soon as `run.sock` binds (prior to multi-second SQLite/Box startup validation), `openboxsync status` / `openboxsync --system status [--check]` waits gracefully across active `systemctl restart` PID handoffs, CLI `openboxsync ignore` mutations use `LONG_IPC_TIMEOUT` with transient-restart retry/fallback, and `OnlineOnly` `/dev/fuse` seals newly-created temporary writers synchronously in `FUSE_FLUSH` (while tracking flushed `LocalScratch` descriptors) so immediate `close() -> rename()` atomic editor saves never race asynchronous kernel `FUSE_RELEASE` delivery.

---

## [0.5.18] — 2026-12-13

### Highlights
- **Cross-Slice Fast+Heavy Backup Pipelining & 2x Heavy-Lane Throughput (`reconciler/backup_chunked.rs`, `reconciler/executor.rs`, `queue.rs`, `transfers.rs`):** Added `BackupHeavyTransferPipeline` with strictly contiguous FIFO `BackupScanCheckpoint` cursor advancement plus byte- and entry-bounded subtree coalescing (`512 MiB` / `1,024` entries), decoupling `>= 20 MiB` chunked uploads from `< 20 MiB` fast-lane batches and directory scans so small-file workers no longer sit idle at per-batch barriers during mixed large-array backups. Raised default heavy-lane concurrency from `2` to `4` workers and increased single-pass chunk reader lookahead to `2` parts to overlap `create_upload_session` and `commit_upload_session` round-trips cleanly on gigabit links.
- **Zero-Write Short Chunked Upload Sessions & Lock-Free `transfer_sessions` Fast Path (`transfers.rs`, `db/tracked.rs`):** Deferred SQLite `transfer_sessions` persistence on brand-new chunked uploads until `>= 16` parts (`128 MiB`) or `>= 12 s` elapsed (running periodic checkpoints off Tokio HTTP/2 workers via `spawn_blocking`, while unconditionally persisting any interrupted or errored session with `>= 1` completed part and short-circuiting empty-table probes via an atomic `may_have_transfer_sessions` hint), eliminating `5` synchronous SQLite write transactions per short chunked file on SSD state drives.
- **Fair Multi-Root Backup Time-Slicing, Full-Order Startup Queue Resequencing & Persisted `last_sync_at` (`daemon/scheduler.rs`, `db/mod.rs`, `cli_headless.rs`, `service.rs`):** Added cooperative checkpoint-boundary `BackupYieldProbe` rotation (`45`-minute fair time-slices with zero wasted in-flight bytes via `rotate_pending_operation_to_tail`) and `resequence_queued_operations_in_order` on startup so multi-terabyte backup volumes never starve sibling roots across days or restarts. Fixed non-root `openboxsync --system status [--check] [--json]` (and bare `openboxsync status` on headless servers) to fall back cleanly to world-readable `public-status.json` with OS PID liveness verification (`is_process_pid_alive`), and persisted `last_sync_at` in SQLite across daemon restarts.
- **Automatic Custom Python (`pyvenv.cfg`) & Conda (`conda-meta/`) Virtual-Environment Detection + Checkpoint Preset-Upgrade Sweep (`ignore.rs`, `db/ignore.rs`, `reconciler/{scanner,planner,backup_chunked}.rs`, `watcher.rs`):** When `env_and_system_caches` is enabled, OpenBoxSync now automatically detects and skips custom-named Python virtual environments (`pyvenv.cfg`) and Conda/Mamba environments (`conda-meta/` layout markers) anywhere on disk while keeping sibling project source code and honoring `!env_dir/` overrides in `.boxignore`, adds container/ML/compiler cache patterns (`**/.nimby/`, `**/.cellpose/models/`, `**/.local/share/docker/`, `**/.local/share/containers/`, `**/.apptainer/cache/`, `**/.singularity/cache/`), and runs a one-time `CURRENT_IGNORE_PRESET_GENERATION` untrack sweep across active backup checkpoints on binary upgrades.

---

## [0.5.17] — 2026-12-13

### Highlights
- **Offline & Restart-Resilient Ignore Rules + Plain-English Daemon Restart Feedback (`openboxsync-ui`):** Unified offline ignore-rule mutations (`apply_offline_ignore_mutation`) across the CLI and GUI so toggling presets, adding/removing global or per-folder ignore patterns, previewing drafts, testing paths, or running the Noisy Folder Advisor while the background daemon is restarting retries automatically and falls back directly to SQLite (`StateStore`) without losing changes or exposing raw `run.sock` socket errors.
- **Automatic Stale-UI Detection & Seamless Relaunch Across Background/CLI Self-Updates:** Background and CLI self-updates (`ApplySelfUpdate` and offline `openboxsync update`) now detect any open `openboxsync-ui` window (`ui-instance.lock`), signal it to close cleanly before the binary swap, persist UI relaunch intent across `systemd --user` restarts (`openboxsync.service` and `openboxsync-desktop.service`), and automatically reopen any older UI window that reconnects to a newer daemon version (with strict `/proc/self/cgroup` unit matching so isolated `--home` runs never disturb a running user service).
- **Core Engine Modularization, Shared Cross-Platform `VirtualFsCore`, `AppConfigSnapshot` & SQLite-Accelerated Folder Advisor:** Decomposed `db`, `daemon`, and `reconciler` into focused submodules, extracted the platform-neutral `VirtualFsCore` (`virtual_fs/{meta_cache,overlay_index,policy,progress}`, unifying directory/metadata caching, zero-SQLite overlay indexing, Linux `/proc` + Windows Defender/Search anti-storm classifiers, `.Trash` short-circuiting, and trailer-seek-safe hydration progress tracking for Linux `/dev/fuse` and Windows `CfApi`), introduced a versioned non-secret `AppConfigSnapshot`, and pushed `analyze_noisy_folders` file grouping into indexed SQLite C (`GROUP BY`).

---

## [0.5.16] — 2026-12-13

### Highlights
- **Fast File-Explorer Browsing, Instant `.Trash` Negative Lookups & Real-App `/dev/fuse` Compatibility:** Modularized the pure-Rust `/dev/fuse` virtual filesystem (`fuse_mount/{protocol,meta_cache,overlay_index,ops,manager}`) and enabled `FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO`, `FOPEN_CACHE_DIR` with active `/dev/fuse` `FUSE_NOTIFY_INVAL_INODE` & `FUSE_NOTIFY_INVAL_ENTRY` kernel invalidations, bounded positive & negative (`nodeid = 0`) dentry caching (dropping KDE `kioclient ls trash:/` across 29 live `OnlineOnly` mounts from `~9 s` / `297` API calls to `0.37–0.76 s` / `0` API calls at `~36 µs` per `.Trash` check), a zero-SQLite in-memory `OnlineOverlayIndex`, warm root preloading with stale-while-revalidate refreshes, sequential `4 MiB` read-ahead, cached `dl.boxcloud.com` redirect URLs, RFC-quoted `If-Range: "<etag>"` with mid-read ETag mismatch protection, KDE Plasma 6 `kioworker` `argv[0]` (`kio_file.so` vs `thumbnail.so`) disambiguation, real `statvfs` free-space reporting, non-executable regular-file `FUSE_ACCESS` permissions, zero virtual `listxattr` clutter (`cp -a` / `rsync -X` safe), zero-upload view-only `O_RDWR` opens in LibreOffice/Okular, `250 ms` fast inline final-FD flush with background handoff, per-request `FUSE_INTERRUPT` isolation, and live `OnlineOnly` remounting after drive reconnects.
- **Unified 6-Item File-Manager Context Menu, KF6 Dolphin Protocol Fix & Immediate Badge Refresh:** Standardized the opt-in right-click menu across KDE Plasma 6 Dolphin, GNOME Files (`Nautilus`), Cinnamon (`Nemo`), MATE (`Caja`), and XFCE (`Thunar`) around 6 clear actions (**Keep on This PC (Offline)**, **Keep Online-Only (0 B Here)**, **Unsync from This PC (Keep on Box)**, **Show Unsynced Box Folders Here...**, **Refresh from Box**, and **Open OpenBoxSync Folders & Cache...**). Fixed a KDE Frameworks 6 `KFileItemActions` `X-KDE-Protocols=file` list-separator bug (with top-level menu placement and content-diff startup self-healing), added `badge_epoch` + D-Bus `org.kde.KDirNotify` cache invalidation in the KF6 C++ plugin, added `cancel_update` and non-destructive user GIO emblem preservation in the Python extension, and added shared FreeDesktop `.desktop` double-escaping, shell/XML quoting, `file://` URI decoding, and leading-`-` filename safety (`desktop_args`).
- **Quiet Non-Blocking Notifications, Single-Instance UI, Named Queue Banner & Live-Trickle Event Cap:** Split desktop notifications into `notifications/{policy,linux,windows}` with user-selectable `NotificationMode` (`ImportantOnly`, `SlowDownloadsProgress`, `QuietTrayOnly`), zero popups on local cache hits or `< 2 s` fast opens, a single `2.5 s` transient replaceable hydration slot with `30 s` per-file cooldown, non-blocking unreachable D-Bus timeouts, and Windows Toast AUMID registration. Enforced single-instance `openboxsync-ui` window activation handoff, inline queued job names + clickable hover tooltips on the non-Overview activity banner, `"Unsynced Box Folders Here"` selective-sync modal, `"Stop Syncing"` confirmation choices (*Keep Local Files* vs *Remove Clean Local Copies*), Adoption Wizard Step 1 preview binding + scrollable Step 2 + cancel/blip recovery, VeraCrypt/LUKS dynamic `st_dev` remount refresh, `inotify` `IN_Q_OVERFLOW` rescan + `max_settle_wait` anti-starvation cap, SQLite `PRAGMA temp_store = MEMORY`, and a `1.5 s` live-trickle `/2.0/events` pagination cap so desktop clients return to `Idle` promptly when another server continuously uploads backups to the same Box account.
- **Hardened AppImage Self-Updater Pre-Swap Smoke/Rollback Gate & Fail-Closed Real-Seam Release Suite:** Added pre-swap `<AppImage>.new --smoke-check` verification (`APPIMAGE_EXTRACT_AND_RUN=1`), automatic `.<AppImage>.prev` rollback protection (swept cleanly once the upgraded daemon boots healthy), symlinked `--appimage-path` target preservation, read-only `/opt` install detection, `systemd --user` cgroup-safe service restart handoff preserving CLI flags, PID-change verification in `openboxsync update`, post-upgrade *"OpenBoxSync Upgraded to vX.Y.Z"* desktop notification, and fail-closed real-seam release gates (`OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1`) exercising `/dev/fuse`, `dbus-run-session`, `GLib`/`Gio`, and real KF6 `KFileItemActions` menu construction in CI and release workflows.

---

## [0.5.15] — 2026-12-13

### Highlights
- **Resilient OAuth/CCG/JWT Token Refresh, Deduplicated 401 Rotation & Progress-Aware Retry Reset:** Added shared bounded exponential backoff + `Retry-After` retries across `NativeOAuth2Provider`, `CcgAuthProvider`, and `JwtAuthProvider` on transient `408`/`429`/`5xx`/transport token-endpoint errors, added proactive still-valid access-token fallback with shared failure cooldown so transient hourly token-server overloads never cause worker thundering herds or abort active syncs, added `AuthProvider::force_refresh_if_matches` so concurrent `401` responses trigger only one refresh, classified transient `AuthError`s as retryable outage errors instead of non-recoverable auth failures (on both active sync batches and daemon startup), and reset durable background op failure counters whenever an interrupted backup scan made verified forward progress.
- **True Single-Pass Large-File Streaming & Whole-Inode Linux Page-Cache Eviction:** Restricted two-pass `/plan` delta upload sessions strictly to existing-file version updates (`existing_file_id.is_some()`), fixing a real-world regression where Box's `session_endpoints.plan` URL forced brand-new large (`>= 20 MiB`) files onto two-pass reads (halving disk reads, eliminating redundant hashing, and dropping wasted `/plan` API calls). Added full-inode `POSIX_FADV_DONTNEED(0, 0)` cleanup on single-pass exit (via RAII guard), Pass-1 hash completion, and after all concurrent multi-part chunk readers finish so large multi-part uploads no longer accumulate gigabytes of pinned Linux `inactive_file` page cache.
- **6x–8x Lower SQLite SSD Write Amplification & Coalesced Small-Subtree Streaming:** Raised batched upload commit flush interval from `250 ms` to `2 s` (preventing 1-file-per-transaction commits under Box's ~290 ms upload pacing), throttled chunked upload-session persistence to every 4 parts / 5s (with unconditional flush on retryable errors), replaced double-scanned per-tiny-folder processing inside `reconcile_backup_large_unit_streaming` with single-pass bounded scanning (`probe_or_scan_small_subtree_with_parent_ignore`, eliminating both double scans and `O(K^2)` parent-sibling scans) and rolling sibling-subtree coalescing (`SmallSubtreeCoalesceBatch`) with throttled checkpointing.
- **Balanced Sync Logging, Richer Path-Free `public-status.json` Telemetry & Expanded Safe Cache Preset:** Moved per-part chunk progress logs to `DEBUG` for files `< 256 MiB` (and coarse 25% `INFO` milestones for `>= 256 MiB`), added periodic 5-minute / 2,000-file `INFO` upload progress heartbeats, exposed path-free `active_unit_completed`, `active_unit_total`, and `rejected_uploads_by_reason` counts in `public-status.json`, and expanded the opt-in `env_and_system_caches` preset with strictly regenerable GPU shader/kernel caches (`.nv/ComputeCache/`, `.triton/cache/`), user trash (`.local/share/Trash/`), installable toolchains/package stores, and Flatpak/Firefox caches.

---

## [0.5.14] — 2026-12-12

### Highlights
- **Unified Mass-Deletion Safety-Stop Re-Evaluation & Auto-Clearing:** Added `evaluate_persisted_circuit_breaker` / `clear_stale_circuit_breaker_report` (`O(limit)` bounded keyset verification with fail-safe unmounted-drive protection) and wired it across daemon startup, live/offline `roots set-delete-policy`, live/offline ignore rule & preset updates, root deselection/disabling/moving/mode-switching, interrupted bulk-delete approval cancellation, drive reconnects, recovery revalidation, and `resume`. Outdated safety pauses (where missing files were already deleted, untracked, ignored, restored on disk, or covered by `keep-on-box` / a raised delete limit) clear automatically and resume syncing, while genuine unresolved mass deletions are never bypassed by `resume`, `revalidate`, or drive reconnects.
- **Live IPC for Backup Delete Policy & Scan Priority (`SetBackupDeletePolicy` / `SetRootScanPriority`):** `roots set-delete-policy` and `roots set-priority` now communicate directly with the running daemon over IPC (with automatic offline SQLite fallback), immediately applying policy updates, clearing outdated pauses, and waking the scheduler without requiring a daemon restart.
- **Universal One-Way `BackupUploadOnly` Scoped Safety & Checkpoint Hygiene:** Added `reconcile_backup_upload_only_scoped_with_hooks` so scoped operations on `BackupUploadOnly` roots (confirmed bulk-delete approval, relaxed ignore rescans, and subtree re-inclusion) stay strictly one-way local->Box with zero remote tree crawls, zero local disk writes, `O(window)` streaming RAM, and full `BackupDeletePolicy` support (while never disturbing the root's main `backup_scan_checkpoint`). Also wired `BackupDeletePolicy` into full `reconcile_and_sync_root_with_hooks`, blocked local-disk `circuit-breaker restore` and offline `.boxignore` writes on read-only `BackupUploadOnly` roots, fixed detached-marker detection during live/offline ignore updates, and added selective per-unit backup checkpoint invalidation on ignore relaxation (plus full checkpoint reset on root move or mode change).
- **Streaming Scanner & SQLite Prefix-Cleanup Optimizations:** Reused `Arc<IgnoreFilter>` across the streaming DFS stack and rolling file windows (eliminating redundant per-directory ancestor `.boxignore` syscalls and compiled glob DFA clones), skipped redundant `rejected_uploads` SQLite range queries on clean backup directories via `O(1)` `has_rejected_uploads_for_root`, swept orphaned `rejected_uploads` and `transfer_sessions` (with passive `PRAGMA incremental_vacuum` on large deletions) inside `delete_tracked_items_by_prefix`, made checkpointed unit progress counts monotonic, and avoided overwriting `last_sync_at` when a scan trips the safety guard.

---

## [0.5.13] — 2026-12-12

### Highlights
- **Universal Box-Forbidden Filename Guard (Fixes Linux `/etc/systemd/system` Backslash Mount Units):** Added `validate_box_item_name` during local directory scanning to cleanly skip filenames rejected by Box's API (such as literal POSIX backslashes `\` in Ubuntu `systemd` unit files `snap-canonical\x2dlivepatch-425.mount`, control characters, trailing spaces, and >255-character names) and record signature-tracked `Invalid Box Name` warnings (`UploadRejectionReason::InvalidName`, with automatic idempotent SQLite constraint upgrade) instead of splitting on `\` into fake folders or failing the sync root.
- **Per-Root Backup Deletion Policy (`roots set-delete-policy` / `--delete-policy`):** Added per-root deletion handling for `BackupUploadOnly` roots (`mirror` default 50-file guard, `keep-on-box` append-only archival mode that preserves backed-up copies on Box forever with zero Box `DELETE` calls or safety pauses, and `limit:<N>` custom delete threshold).
- **Fast Scoped `circuit-breaker approve` & Headless Pause Observability:** Scoped confirmed bulk-deletion approvals to the tripped `topmost_missing_prefixes` (completing in seconds instead of blocking the CLI across multi-terabyte volumes), added explicit `ERROR` logging when the bulk-deletion safety guard trips, and exposed strictly path-free `circuit_breaker_root`, `circuit_breaker_deletes`, `circuit_breaker_limit`, and `pause_reason` fields in `public-status.json`.
- **Expanded Server Cache Preset & Automatic Stale Warning Cleanup:** Added ephemeral auto-pruned AI-CLI cache/history directories (`**/.claude/cache/`, `**/.claude/file-history/`, `**/.claude/backups/`, `**/.claude/debug/`, `**/.claude/shell-snapshots/`, `**/.claude/sessions/`, `**/.codex/sessions/`, `**/.codex/log/`, while preserving user `CLAUDE.md`, `settings.json`, `skills/`, and `config.toml`) to `env_and_system_caches`, and swept matching stale `rejected_uploads` warnings whenever ignore rules or presets are enabled.

---

## [0.5.12] — 2026-12-12

### Highlights
- **Constant-Memory Rolling-Window Streaming Engine for Huge `BackupUploadOnly` Volumes:** Replaced monolithic per-folder loading with an adaptive recursive subtree splitter and `O(window)` (`4,096`-item) keyset rolling-window engine across both nested directories and flat zero-subdirectory roots. Giant folders and million-file flat directories now split automatically into bounded memory slices with durable per-directory and mid-directory file-cursor checkpoints (`active_unit`, `active_unit_dir_cursor`, `active_flat_dir`, `active_flat_file_cursor`), enforce a cumulative `> 50` mass-delete circuit breaker across rolling windows, trip immediately on huge locally deleted folders with a single `GET /folders/{id}` + indexed SQLite summary, and remain permanently subtree-checkpointed on both initial and scheduled rescans.
- **SQLite v3 Lean Partial Indexes & Batched Single-Transaction Upload Commits:** Upgraded the SQLite schema (`v2 -> v3`) to drop redundant full-table indexes, replace `sync_state`, folder, `(dev, ino)`, and file-size indexes with lean partial indexes plus composite `idx_tracked_items_parent_v3(parent_box_id, sync_root_id, name)` for `O(window)` direct-file keyset seeks, reclaim freed B-tree pages via `PRAGMA incremental_vacuum`, and batch completed upload writes (`tracked_items` + `activity_log`) into single WAL transactions (flushed every `<= 32` items / `<= 250 ms` and unconditionally on shutdown/cancel).
- **Hardware-Accelerated `ring::digest` Hashing, Overlapped Chunk Pipeline & Linux Page-Cache Eviction:** Switched all hot `SHA-1`/`SHA-512` hashing paths to BoringSSL SIMD/SHA-NI/ARMv8-Crypto assembly (`ring::digest`), overlapped sequential disk read + mutation checks + hashing of chunk `N+1` with HTTPS upload of chunk `N` via a bounded producer-consumer channel, and added Linux `posix_fadvise(POSIX_FADV_SEQUENTIAL | POSIX_FADV_DONTNEED)` across all upload/hashing paths so multi-terabyte backups no longer bloat kernel page cache or push host services into swap.
- **Allocator, Thread-Pool, Rate-Limit Pacing & Shutdown Hardening:** Adopted `mimalloc` in `openboxsync-daemon`, shrunk `SyncAction` (`352 B -> <= 136 B`), bounded Tokio workers to `2..=4` (`max_blocking_threads(16)`), added `MALLOC_ARENA_MAX=2` + `Nice=10` + `IOSchedulingClass=idle` to the `--system` systemd unit, added a learned `UploadWrite` rate-limit pacing floor to eliminate `429` sawtooth cycles, wired cooperative `shutdown_cancel` into `BoxApiClient` sleeps/requests for instant `SIGTERM` unwind, added early outage-streak batch abort (`5` consecutive failures or auth/DB errors), raised the fast-root startup probe cap to `10,000` entries with startup queue re-ranking, and accelerated local tree scans with zero-extra-syscall `.boxignore` detection and bounded `2..=4`-thread parallel directory walking.
- **Live-Churn Hardening, Targeted Verified Restore (`--prefix` / `--verify-only`) & Opt-In Server Cache Ignore Preset:** Added pre/post-read `fstat` mutation guards on small and chunked uploads (`O_NOFOLLOW`), bidirectional File<->Folder type-swap and case-collision convergence fixes, `restore --prefix <SUBPATH>` and read-only `--verify-only` integrity audits, and an opt-in `env_and_system_caches` ignore preset (`miniconda3/`, `anaconda3/`, `.cache/`, `.vscode-server/`, `.pnpm-store/`, `snap/`, `.Trash-*/`, etc.).

---

## [0.5.11] — 2026-12-12

### Highlights
- **Incremental Top-Level Subtree Checkpointing for Large `BackupUploadOnly` Roots:** Large uncompleted `BackupUploadOnly` roots (`>= 2` top-level folders and `>= 2,000` non-ignored entries) now scan, plan, and upload one top-level folder at a time (starting with root-level files), persisting completed subtrees in SQLite `meta` (`backup_scan_checkpoint:<root_id>`) and releasing allocator arenas between subtrees. Server reboots or restarts now skip finished top-level folders immediately without rescanning untouched trees, peak scan/upload RSS stays bounded to a single top-level folder instead of the entire volume, sibling `case_collision` records remain strictly isolated per subtree, and the checkpoint clears automatically once all subtrees complete (and on root removal).
- **Remote-Deleted + Locally-Modified Re-Upload Safety Fix:** Fixed a 3-way reconciliation edge case where a file deleted on Box while modified locally emitted `UploadNewFile` without untracking the vanished Box ID first, which could hit SQLite's `UNIQUE(sync_root_id, rel_path)` constraint upon upload completion.

---

## [0.5.10] — 2026-12-12

### Highlights
- **Built-In Verified Disaster-Recovery Restore CLI (`openboxsync restore`):** Added a standalone, one-way, SHA-1-verified, resumable restore command (`openboxsync restore --box-folder-id <ID>|--root <ROOT> --to <DIR> [--dry-run] [--overwrite] [--concurrency N] [--json]`) powered by `openboxsync_core::restore::execute_verified_restore`. Crawls Box concurrently, validates all remote names against path traversal, skips already-verified identical local files for seamless crash-recovery resume, preserves differing local files unless `--overwrite` is requested, honors `--max-download-kbps`, and never writes to Box or the daemon's sync database.
- **Fast-Root-First Initial Backup Ordering & Per-Root Priority (`roots set-priority`):** Added bounded millisecond-scale directory probing (`<= 2,000` entries / `50 ms`) and explicit per-root scan priorities (`openboxsync roots set-priority <ROOT> high|normal|low` + `roots add --priority ...`) so small critical initial backups (such as `/etc`) finish within minutes ahead of multi-terabyte volumes, while already-started large backups resume ahead of untouched large volumes.

---

## [0.5.9] — 2026-12-12

### Highlights
- **Single-Pass Streaming Chunked Uploads for Brand-New Large Files:** Eliminated the full-file pre-hash pass and unused SHA-512 computation on brand-new chunked uploads (`>= 20 MB`) in `transfers.rs`, reading each chunk sequentially once while updating whole-file SHA-1 on the fly and streaming parts immediately within the `<= 32 MiB` in-flight byte budget — halving disk reads across multi-terabyte backups (9.6 TB instead of 19.2 TB) and cutting hashing CPU nearly in half while preserving `/plan` delta reuse for existing-file updates and interrupted session resumes.
- **Instant `BackupUploadOnly` Resume (Zero Redundant Parent `GET /items` Listings):** Skipped Step 3c parent-folder `GET /2.0/folders/{id}/items` pre-crawls for `BackupUploadOnly` roots (where remote siblings are never downloaded and HTTP `409` adoption/version-upload already reconciles any pre-existing Box item), eliminating 100,000+ API calls, ~1.7-hour stalls, and multi-GB folder-listing cache bloat when resuming million-file server backups.
- **Privacy-Safe Live Progress Counts & Rate-Limit Telemetry in `public-status.json`:** Added strictly path-free `active_root`, `active_stage`, `progress_done`, `progress_total`, `queued_operations_count`, and Box API request/429/retry counters to `SystemBackupPublicStatus` (and rendered active progress cleanly in the desktop Settings read-only System Backup card) without ever leaking user filenames, paths, or secrets.

---

## [0.5.8] — 2026-12-12

### Highlights
- **Graceful Handling of Vanished, Replaced, or Actively Changing Local Files During Multi-Hour Backups:** Fixed a live multi-user backup failure where a single ephemeral file disappearing (`ENOENT`), becoming unreadable (`EACCES`), shrinking mid-read (`UnexpectedEof`), or being replaced by a directory/symlink/FIFO between scan and upload aborted the entire sync root at the finish line. `upload_file_smart` now validates regular files via `symlink_metadata` without following symlinks or blocking on pipes, `execute_single_transfer_action` skips transient local source errors cleanly with an `upload_skipped_local` activity entry (without polluting `rejected_uploads`), and `execute_plan_with_hooks` prioritizes cooperative cancellation over deferred non-cancel transfer errors so shutdown/preemption always re-queues cleanly.

---

## [0.5.7] — 2026-12-12

### Highlights
- **Adaptive Box Upload-Creation Pacing & Full Upload-Write Rate-Limit Isolation:** Expanded the isolated `UploadWrite` rate-limit bucket in `BoxApiClient` to cover all Box upload-creation `POST` endpoints (`files/content`, `files/{id}/content`, `files/upload_sessions`, `files/{id}/upload_sessions`, and `upload_sessions/{id}/commit`) so neither direct uploads nor session create/commit `429` bursts ever stall concurrent multi-GB chunked `PUT` part transfers or metadata/FUSE calls, and added an adaptive upload-write slot pacer (`~255ms` initial spacing after a real `Retry-After >= 2s` quota `429`, stepping up gently under sustained pressure and relaxing back to `0ms` after 5 quiet minutes) to eliminate burst-and-retry `429` storms and wasted multipart re-uploads while keeping short desktop bursts and local tests 100% unthrottled.

---

## [0.5.6] — 2026-12-12

### Highlights
- **Isolate Small-File Upload `429` Cooldowns From Chunked Large-File Streams:** Split `BoxApiClient`'s `429 Retry-After` cooldown into separate `SmallUpload` (`POST .../files/content`) and `General` (metadata, folder creation, downloads, and chunked `upload_sessions`) buckets so hitting Box's ~240 uploads/min small-file burst limit never pauses concurrent multi-GB heavy-lane chunked uploads or FUSE hydration reads for 15–19 seconds, and tuned `DEFAULT_FAST_LANE_WORKERS` back to `4` (matching Box's 4 uploads/sec small-file ceiling while keeping `DEFAULT_REMOTE_FOLDER_CREATE_CONCURRENCY = 8` for fast ~950 folders/min folder creation).

---

## [0.5.5] — 2026-12-11

### Highlights
- **Eliminate Multi-Gigabyte Pre-Allocated Transfer-Future RAM Spike (`~10 GB -> ~130 KB`):** Added `TwoLaneExecutor::execute_all_lazy_streaming_cancellable` and switched `execute_plan_with_hooks` from eagerly materializing `N` unpolled `async move` transfer futures + `N`-slot result vectors up front (which allocated `~10 GB` of RAM on 1.5M-file initial backups) to lazy on-demand future construction bounded strictly to the active worker window (`<= 20` futures in memory at once) with zero-allocation streaming result tallying.

---

## [0.5.4] — 2026-12-11

### Highlights
- **Eliminate `O(N²)` Resume Stall on Million-File Backups & Parallelize Parent Folder Checks:** Replaced linear `O(N × M)` prefix deduplication in `coalesce_rel_prefixes` with an `O(N · depth)` `HashSet` ancestor lookup (cutting multi-minute 100% CPU stalls on resumed million-file backups to milliseconds), pre-indexed POSIX `(dev, ino)` local move matching in `reconcile_three_way_with_inode_policy` for `O(1)` lookup, and parallelized Box parent-folder lookups in `reconcile_local_full_disk_diff_with_hooks` with adaptive concurrency (`8`) and `O(1)` case-insensitive name indexing.

---

## [0.5.3] — 2026-12-11

### Highlights
- **5×–8× Faster Initial Folder Tree Creation, 8-Worker Small-File Uploads & Live `--system` Status Refresh:** Replaced sequential 1-at-a-time remote Box folder creation with level-by-level parallel creation (`DEFAULT_REMOTE_FOLDER_CREATE_CONCURRENCY = 8`, automatically adapting down on HTTP `429` via `BoxApiClient::effective_crawl_concurrency`, skipping descendants of rejected parents with zero wasted API calls, avoiding redundant rejected-upload deletes, and batching SQLite `bulk_upsert_tracked_items` commits in 64-folder waves with flush-on-cancel safety). Raised default small-file fast-lane transfer concurrency (`DEFAULT_FAST_LANE_WORKERS`) from `4` to `8`, and added a 30-second periodic refresh of sanitized `public-status.json` in `--system` backup mode so long initial uploads always report live progress without requiring `sudo`.

---

## [0.5.2] — 2026-12-11

### Highlights
- **Fix `BackupUploadOnly` & `LowFreqClone` Remote-Event Self-Preemption Loop:** Stopped `BackupUploadOnly` roots from opening Box realtime long-poll channels or reconciling remote Box events (including manual `SyncNow`), prevented `RemoteEventsSync` from preempting active Priority 3 background scans (`LowFreqScan` / `SyncNow` / `ScanLocalNow`) on their own upload echoes while keeping Priority 2 ordering ahead of queued roots and preserving immediate Priority 1 interactive preemption, and prevented the periodic low-frequency scheduler from enqueuing duplicate `LowFreqScan` rows while a root's scan is already running.
- **Large Directory-Tree Scan Memory Optimization & `--system ignore` Permission Fix:** Switched `scan_local_subtree_checked_with_progress`'s directory stack from per-folder deep `IgnoreFilter` clones to copy-on-write `Arc<IgnoreFilter>` (eliminating multi-gigabyte regex/DFA duplication across `100K+`-folder trees), moved new local scan entries by value and dropped diff/planning buffers before `execute_plan_with_hooks` with Linux glibc `malloc_trim(0)` heap reclamation, and updated offline `openboxsync --system ignore ...` commands to preserve `0755` permissions on `--system` state roots.

---

## [0.5.1] — 2026-12-11

### Highlights
- **Unified Smart Right-Click Actions & Desktop Notifications (`Dolphin`, `Thunar`, `Nautilus`, `Nemo`, `Caja`):** Merged the duplicate file-manager right-click items into two smart actions (**Always Keep Offline** and **Make Online-Only**) that automatically do the right thing depending on what you right-click: **Make Online-Only** (`openboxsync unpin`) now automatically converts clean synced subfolders inside regular local folders to `0 B` Online-Only mounts as well as unpinning items inside existing Online-Only folders, while **Always Keep Offline** (`openboxsync pin`) restores carved-out Online-Only subfolders back to native local sync as well as pinning items inside Online-Only folders. Added `--notify` desktop notifications across right-click actions (`pin`, `unpin`, `make-online-only`, `restore-local`, `sync`) plus Nautilus/Nemo/Caja menu actions (with a delayed progress notice for multi-second transfers) so completions, already-offline items, and blocked actions (such as unsynced edits, single files inside regular local roots, top-level roots, paused sync, or a stopped daemon) are always clearly reported instead of failing silently.

---

## [0.5.0] — 2026-12-06

### Highlights
- **Cross-Platform Core Abstraction & Windows Two-Way Sync Foundation:** Isolated OS-specific primitives behind a dedicated platform layer (Unix `run.sock` vs. current-user-DACL Windows Named Pipes, `/etc/passwd` `getpwuid_r` vs. Win32 Known Folders + portable `<exe>.home\`, `/etc/machine-id` vs. `MachineGuid`, `chmod 0600` vs. NTFS owner-only ACLs + optional DPAPI token protection, `.desktop` vs. `HKCU\...\Run` autostart, `ksni`/`zbus` vs. Win32 `Shell_NotifyIconW` tray + Toast notifications, and `/proc/self/mountinfo` vs. `WM_DEVICECHANGE` + `FindFirstVolumeW`/`GetLogicalDriveStringsW` covering VeraCrypt, `subst`, and SMB mapped drives). Added Windows sync safety across the core engine: strict `/` SQLite `rel_path` normalization, lexically collapsed `\\?\` / `\\?\UNC\` extended-length paths, non-destructive validation of Windows reserved/forbidden filenames, mandatory file-lock backoff retries, single-root recursive `ReadDirectoryChangesW` watching (avoiding child-directory rename/delete sharing locks), native NTFS/ReFS file-index move tracking, and a `windows-latest` CI gate.
- **Online-Only `/dev/fuse` & Hydration Cache Concurrency Hardening:** Eliminated flush-vs.-edit and flush-vs.-rename data-loss races across atomic saves, in-place `O_TRUNC` edits, `412` conflict uploads, `403`/rejection handling, file renames, and enclosing folder renames via copy-on-write upload snapshotting (`active_upload_paths`), atomic `migration_lock -> write_staging_lock` finalization, duplicate-flush deduplication, reference-checked staging unlinks, and garbage-collected per-path mutation generation counters; atomically rebound descendant SQLite `dirty_staging_files`, `rejected_uploads`, `pinned_items`, pending flushes, and open writable handles across `OnlineOnly` folder renames without resurrecting ghost inodes; released `write_staging_lock` during network downloads in `open_writable_existing`; lazily reopened `WritableStagingHandle` after `dup()` + `close()` `FUSE_FLUSH` so continued writes on the original descriptor succeed; replaced `Notify`-based single-flight deduplication in FUSE directory fetches and hydration block reads with cancellation-safe `watch` channels and RAII guards (`DirFetchGuard` with error/cancel broadcast, `InFlightBlockGuard`, `ActiveBlockReaderGuard`, `PoolReservationGuard`) preventing lost wakeups, offline retry storms, leaked cache reservations, and mid-flight abort deadlocks; added `children_by_parent` indexing and `O(1)` lookup, open-handle inode retargeting, `EINTR`-safe `/dev/fuse` reply writes, and tracked background-flush cancellation on unmount.
- **Sync Engine, Transfer Resilience, Daemon & Desktop UI Responsiveness:** Added cooperative `CancelSignal` cancellation across `TwoLaneExecutor` pause/semaphore waits plus bounded in-flight `JoinSet` task windows (eliminating shutdown-while-paused deadlocks and multi-thousand-file task memory spikes); added automatic mid-stream HTTP `Range` download resume on TCP drops, inline SHA-1 hashing on fresh downloads, deterministic `<= 250`-byte `.boxpart` fallback names for near-255-byte filenames, and single-pass small-file hashing/streaming uploads without duplicate `Vec` copies; fixed `BackupUploadOnly` HTTP `409` collisions to version-upload cleanly without attempting local conflict-copy writes on read-only sources; added immediate `Notify` wakeups and adaptive slice pacing to `BandwidthLimiter`; added explicit connect/request timeouts across OAuth/CCG/JWT auth clients and `15s` read/write timeouts plus shutdown wakeup in the IPC server so hung clients never stall healthy requests or pin connection permits; dropped the daemon state mutex before SQLite queries in `build_status()`; batched dynamic folder-watch updates to parse host mounts once per burst; preserved `--log-format json` during `systemd` unit self-healing; hardened `openboxsync-ui`'s `IpcBridge` with generation-gated stale-response suppression (auth flow switching, adoption polling, and ignore-pattern testing) and single-flight directory-picker / activity-poll RAII guards; and fixed Windows tray `HICON` reuse and `WM_DEVICECHANGE` window teardown.
- **Heavy-Load Automated Stress-Test Suites:** Added isolated multi-process and core stress suites verifying 1,007-file mixed small + chunked upload/download bursts under injected HTTP `503`/`429` errors, mid-stream TCP disconnects, dynamic bandwidth unthrottling, rapid folder renames, delta `/plan` chunk reuse, read-only `BackupUploadOnly` `409` handling, 24-reader 6×-cache-cap hydration pressure with mid-flight aborts + pin/unpin + copy-on-write/rename/`412`-conflict flush races + cache-write faults + mutation-counter GC, rapid Pause/Resume/Shutdown IPC bursts alongside silent hung clients, live FUSE folder renames with dirty/uploading/open-writer children, UI bridge stale-event suppression, and 6-process concurrent `/dev/fuse` + `inotify` editing with zero leaked file descriptors or orphaned mounts.

---

## [0.4.10] — 2026-12-04

### Highlights
- **Headless Linux, SSH, HPC & Standalone Server Tarballs:** Added explicit `--headless` mode (`OPENBOXSYNC_HEADLESS=1`) plus automatic headless detection when `DISPLAY` and `WAYLAND_DISPLAY` are unset (disabling D-Bus tray registration, desktop notifications, and automatic `--ui` launches with zero D-Bus noise), structured single-line JSON logging (`--log-format json`), graceful non-FUSE operation for disk-backed roots, and standalone `openboxsync-headless-x86_64.tar.gz` and `openboxsync-headless-aarch64.tar.gz` release archives requiring only `glibc >= 2.35` (zero `libfuse2` or GUI libraries).
- **SSH Copy-Paste OAuth 2.0 & Native Box Enterprise Server Auth (CCG & JWT):** Added interactive and scripted `--manual-code` / `--auth-code` OAuth 2.0 sign-in for SSH sessions plus pure-Rust unattended Box **Client Credentials Grant** (`--provider ccg`, `enterprise` or `user` subject) and **JWT Server Auth** (`--provider jwt`, supporting `RS256`, `RS384`, `RS512`, and `ES256` with automatic Box Developer Console `boxAppSettings` PBES2-encrypted PKCS#8 private-key import into `0600` `<state_root>/auth/`) and optional `As-User` impersonation.
- **Complete CLI Lifecycle, `systemd` Service Generator & Bandwidth Rate Limiting:** Added `--json`-ready CLI parity for `setup`, `ls`, `roots list|add|move|remove|set-mode`, `deselect-subtree`, `conflicts list|resolve`, `recovery status|apply`, and `bandwidth status|set`; `openboxsync service install|uninstall|status` for `~/.config/systemd/user/openboxsync.service` (with startup `ExecStart=` self-healing and zero-leftover uninstall) and `--system`; deterministic `status --check` monitoring exit codes (`0`/`2`/`3`/`4`/`5`) with `--alert-cmd`; live GCRA upload/download bandwidth limits (`--max-upload-kbps`, `--max-download-kbps`, `--low-freq-interval-secs`); and on-demand kernel `inotify` instance allocation (`0` `inotify` instances when no `ActiveTwoWay` folders are watched).
- **Read-Only Multi-User System Backup Mode (`BackupUploadOnly` + `--system`):** Added `backup-upload-only` one-way (`local -> Box`) sync mode with detached root markers (`<state_root>/backup-markers/<uuid>.json`) guaranteeing **zero** local writes, downloads, overwrites, renames, or deletions inside backed-up directories (even on `0555` read-only mounts), paired with an isolated non-root `openboxsync-system.service` (`/var/lib/openboxsync`, `AmbientCapabilities=CAP_DAC_READ_SEARCH`, `ProtectHome=read-only`) and a sanitized read-only **System Backup Service** monitor card in **Settings**.

---

## [0.4.9.2] — 2026-12-04

### Highlights
- **Strict `@box/cli` Desktop Keyring Isolation & Cancellable Lock Handling:** Blocks systemd `$XDG_RUNTIME_DIR/bus` session D-Bus fallback on `@box/cli` subprocesses so `@github/keytar` (`v4.9.0+`) always writes credentials strictly inside `<state_root>/.box/`, retains `--name` during `--reauthorize`, respects the active `default` CLI environment, and switches `box-cli.lock` acquisition to non-blocking cancellable polling.
- **Ambiguous Upload Version & Session Commit Reconciliation:** Reconciles `< 20 MB` file version uploads (`412`/`5xx`/timeouts) and chunked upload session commits (`202 Accepted` + `409`/`412` size and SHA-1 verification) against Box without creating duplicate uploads, records `400` invalid/overlong item-name rejections cleanly, honors fractional and `0`-second `Retry-After` headers safely, and redacts signed download CDN paths across error diagnostics.
- **Subdirectory `.boxignore` Parity, Watcher Burst Safety & Live FUSE Cache Updates:** Compiles ignore globs with strict path-separator boundaries (`*` never crosses `/`), loads nested `sub/.boxignore` files consistently across local/remote sync, untracking, and `inotify` directory watches (with zero extra startup `stat` calls and retry-safe cache commits), preserves deep folder edits during `40+` top-level file bursts, serializes ignore updates through `OperationCoordinator` with immediate **Online-Only** FUSE directory cache invalidation, and includes `LowFreqClone` roots in manual **Sync Now**.
- **Settings UI & File-Manager Badge Hardening (`Dolphin`, `Nautilus`, `Nemo`, `Caja`):** Separates draft ignore-rule previews from the **Live Path Tester**, refreshes the **Heavy & Noisy Folder Advisor** after **Online-Only** conversions, prevents temporary daemon restarts or socket timeouts from caching folders as untracked for 15 seconds, dispatches GTK badge invalidations on the main loop with automatic 2-second `"syncing"` refresh, and wakes the KDE Dolphin badge worker immediately on window close.

---

## [0.4.9] — 2026-12-04

### Highlights
- **Shared Actor-Wide Rate-Limit Pacing & Write-Timeout Reconciliation:** All concurrent sync, adoption, transfer, and Online-Only FUSE workers now coordinate on a shared `429 Retry-After` cooldown gate (with bounded randomized backoff jitter and instant cancellation support) and reconcile uncertain network timeouts or `5xx` gateway retries against Box before failing on `409` name collisions — preventing rate-limit storms and duplicate uploads.
- **Box `request_id` Error Diagnostics & Safe Multipart Uploads:** Captures Box's `request_id` from JSON error envelopes and `box-request-id` headers across logs and errors (while strictly redacting tokens and download URLs), exposes lightweight API request/retry telemetry in `openboxsync status`, validates Box's 255-character item-name limit, and sanitizes multipart `Content-Disposition` headers to pure ASCII while preserving exact UTF-8 filenames in JSON metadata.
- **Hardened `@box/cli` Isolation (`v4.6.0`–`v4.10.1+` Safe):** Strips desktop keyring environment variables (`DBUS_SESSION_BUS_ADDRESS`, `GNOME_KEYRING_CONTROL`) on `@box/cli` subprocesses so `@github/keytar` (`v4.9.0+`) keeps credentials strictly inside `<state_root>/.box/`, serializes concurrent CLI calls via `<state_root>/tmp/box-cli.lock`, fixes OAuth 2.0 vs. JWT/CCG token retrieval, automatically selects a free callback port (`3000, 3001, 4000, 5000, 8080`), verifies post-login identity via `box users:get me --json`, and adds a **Check CLI** button in Setup plus `--code` terminal login support.
- **Automated Upstream `@box/cli` Compatibility CI:** Added a weekly and manual GitHub Actions contract workflow (`box-cli-compat.yml` + `scripts/check-box-cli-compat.sh`) validating `@box/cli@4.6.0` and `@box/cli@latest` without credentials and alerting via a deduplicated issue if upstream CLI flags change.

---

## [0.4.8] — 2026-12-04

### Highlights
- **Global & Per-Folder Ignore Rules + One-Click Preset Packs:** Added user-configurable ignore patterns in **Settings → Ignored Files & Noisy Folder Advisor** (with a quick shortcut in **My Folders**) and via `openboxsync ignore list|add|remove|preset|test`, including five curated preset packs (Python/ML caches, compiled build outputs, IDE metadata, logs/temp files, and optional `.git/` repositories) evaluated consistently across disk sync, In-Place Folder Adoption, and **Online-Only** FUSE mounts.
- **Safe, Instant Untracking & Zero-Crawl `.boxignore` Edits:** Adding or tightening ignore rules — whether in **Settings**, via CLI, or by editing `.boxignore` — stops tracking newly ignored items locally and detaches `inotify` watches immediately with **zero Box deletions**, **zero local file deletions**, and **zero remote folder crawls** (while relaxing rules rescans only affected subtrees).
- **Live Pattern Tester & Protected Safety Guards:** Added an interactive **Live Pattern Tester** (`openboxsync ignore test`) that shows which rule layer matched (including `!` keep overrides) and previews how many currently tracked files and folders match a draft pattern before saving, while locking internal OpenBoxSync safety markers and temporary files against accidental disabling.
- **Sub-50ms Heavy / Noisy Folder Advisor:** Added an instant local advisor (`openboxsync analyze-root` and **Settings**) that spots large, high-file-count, or build/cache folders without extra disk or cloud scans and offers one-click **Ignore Globally**, **Ignore This Folder**, or **Make Online-Only (0 B)** actions.

---

## [0.4.7] — 2026-12-04

### Highlights
- **Local-First Single-File Sync & Smart "Sync Now":** Editing or renaming a single file inside a large watched folder now checks only the changed item locally and on Box without walking untouched nested subfolders, and clicking **Sync Now** after the live Box event stream catches up checks local disk changes directly instead of re-crawling all cloud folders.
- **Empty-File Move Safety & Verified Folder Moves:** Prevented empty (`0-byte`) files in separate folders from matching each other by empty content hash as false cloud moves, accelerated large-baseline folder-move detection via binary search, and verified pre-matched moved root folders on Box before planning.
- **Instant Startup Socket, `.boxignore`-Clean Folder Watches & Parallel Shutdown:** Bound and started the local IPC server before background folder-watch and temp-file sweeps, skipped `lstat` calls on normal files during startup `.boxpart` checks, skipped `.boxignore`d build/cache directories in `inotify` watches, skipped idle 5-second dirty-staging database polls when no Online-Only files are staged, and unmounted **Online-Only** FUSE mounts in parallel on shutdown/logout.
- **Seamless "↻ Syncing" Badge Handoff & Non-Blocking GNOME/Nemo/Caja Badges:** Kept watched local files badged as **Syncing** continuously from initial file edit through queued/running small-file uploads, cached badge runtime metadata in Dolphin, and upgraded the Python `Nautilus`/`Nemo`/`Caja` extension to use negative caching and coalesced background batch requests off the main window thread.

---

## [0.4.6] — 2026-12-03

### Highlights
- **New "✔ Local Copy" Cloud-Sync Indicator:** Every locally stored synced file and folder in **My Folders** now clearly shows a **"✔ Local Copy"** status pill (*"Synced to Box cloud and saved as a local copy on this computer"*) — even inside large directories with more than 256 items — alongside **"📌 Pinned Offline"** and **"☁ Online-Only (0 B)"**.
- **Refreshed File-Manager Synced Emblem & Automatic Upgrade Refresh:** Upgraded the local-copy file-manager overlay badge (`emblem-openboxsync-offline.svg`) to a crisp green cloud-check icon distinct from blue cloud-only items, and added automatic version tracking so in-place AppImage upgrades seamlessly refresh installed `Dolphin`, `Nautilus`, `Nemo`, `Caja`, and `Thunar` badge plugins and icons.
- **0% Idle CPU & Sub-5ms Badge Lookups on Large / Encrypted Drives:**
  - Fixed a SQLite prefix-query scan issue that linearly scanned large `tracked_items` tables on every badge or folder check, speeding up folder prefix lookups by **over 2,000×** (`< 0.05 ms` vs. `~22 ms`) and adding `O(1)` trigger-maintained per-root item counts.
  - Replaced per-path disk walks and repeated `/proc/self/mountinfo` + `canonicalize` symlink scans across nested **Online-Only** mounts with zero-syscall lexical root matching, one batched database snapshot per sync root, and live in-memory `inotify` dirty-prefix tracking (`0` extra per-file disk reads on actively watched folders), cutting 256-item badge batches on multi-mount encrypted drives from `~20 s` down to **a few milliseconds**.
  - Updated the KDE Dolphin overlay plugin and the `--ui` window so background polling stops completely (`0.0%` CPU) once items finish syncing or when the app window is unfocused/minimized, and added instant socket-disconnect cancellation so timed-out client requests never pile up in the daemon.
- **50%+ Fewer Disk Operations on Sync & Folder Actions:** Eliminated duplicate and triplicate folder scans when skipping folders or switching subfolders to **Online-Only**, pre-filtered ignored and special entries from directory stream types before calling `stat`, skipped redundant directory `lstat` calls on non-POSIX filesystems, and deferred creation-timestamp queries strictly to rare case-collision checks.
- **Desktop Task Manager ("Applications" Tab) Visibility:** Detached desktop daemon launches now register an XDG `app-openboxsync` user scope (with automatic fallback when `systemd --user` is unavailable) alongside `StartupWMClass=openboxsync`, so KDE Plasma System Monitor and Mission Center display **OpenBoxSync** directly on the **Applications** page rather than hiding it under Background Processes.

---

## [0.4.5] — 2026-12-03

- **`O(1)` Single-Call Folder Rename & Move:** Renaming or moving a tracked folder subtree (even across non-POSIX `NTFS`/`exFAT`/`fuseblk` drives) now executes a single Box folder update call plus one atomic database prefix rewrite instead of re-creating folders and moving child files one by one.
- **Fast Top-Level Root Moves & Echo Suppression:** Moving files at the top level of a sync root now performs a fast shallow directory check instead of rescanning all subdirectories, with pre-write `inotify` suppression to prevent self-triggered rescans.
- **Clear Guidance When Box Blocks Shared-Item Moves (`HTTP 403`):** Moving collaborator-owned shared items that Box restricts now triggers an immediate desktop notification and an in-app banner with a one-click **Keep a Separate Copy in Target Folder** option.
- **Verified In-Place AppImage Self-Updater:** Optional `48h` GitHub Release check (never auto-installing silently) with **Upgrade & Restart** in **Settings** / tray and `openboxsync update` in the CLI, verifying `SHA-256` checksums and ELF64/AppImage v2 headers before atomically swapping the binary and restarting cleanly.

---

## [0.4.4] — 2026-12-03

- **Lossless Event-Stream Pagination:** Drains large bursts of Box `/2.0/events` changes incrementally without unmounting unaffected **Online-Only** folders or falling back to full-account crawls.
- **Automatic Crash / Power-Loss Integrity Check:** Detects unclean daemon exits on startup, runs a full database `integrity_check`, cleans up stale mounts/sockets, and resumes safely.
- **Unified One-Click Launch & Root Guard:** Opening OpenBoxSync from the Application Menu automatically starts the background daemon if needed (with a manual **Start Background Sync** button when stopped), reuses the running daemon when double-clicking the AppImage directly, and blocks accidental `sudo`/root launches that would mis-own user files.

---

## [0.4.3] — 2026-12-02

- **Interactive Bulk-Deletion Review Panel:** When `> 50` local files are deleted at once, **Overview** and **Safety & Log** now show affected folders, total size, and sample files with three clear choices: **Confirm & Delete from Box Too** (using single-call recursive folder deletion where safe), **Restore Missing Files from Box**, or **Keep on Box (Skip on This PC)**.
- **High-Descriptor & Badge Concurrency Hardening:** Raised daemon file-descriptor limits, bounded concurrent IPC/badge workers, and eliminated remote `ITEM_TRASH` full-crawl escalations after confirmed bulk deletes.

---

## [0.4.2] — 2026-12-02

- **Durable Preemptive Operation Queue:** Interactive user clicks (`Make Online-Only`, `Skip`, `Restore Local`) now preempt heavy background scans in under a second instead of returning busy errors, backed by a crash-safe persistent operation queue and live progress cards in **Overview**.
- **Local-First Delta Scans & Adaptive `429` Pacing:** Local disk diffs verify only changed items against Box and automatically step down crawl concurrency during Box rate-limit bursts.

---

## [0.4.1] — 2026-12-02

- **Unified My Folders Tree & Queued Status Actions:** Combined folder management and cloud browsing into a single **My Folders** view with filter chips (*All Items*, *Local*, *Online-Only*, *Skipped*), inline per-row action queues, and a **`+ Add Mount Point`** picker.

---

## [0.4.0] — 2026-11-30

- **In-Place Folder Adoption Wizard (`0 B` Linking):** Read-only pre-flight scan and 3-step GUI/CLI adoption workflow pairing identical, case-renamed, and moved files via size-gated `SHA-1` without re-uploading or re-downloading, with smart timestamp-anomaly detection and four resolution presets.
- **Subfolder `Online-Only (0 B)` Carve-Outs:** Convert individual heavy subfolders inside a local sync root into `0 B` on-demand virtual mounts while keeping sibling folders natively offline on disk, with mount-safe `inotify` watching and live remote rename healing.

---

## Earlier Releases

- **`[0.3.1]`** — Passive system-tray auto-tuck (`Status::Passive` with **Pin Icon to Panel** override) and `4×4`-supersampled HiDPI 3D kraft-cardboard icons.
- **`[0.3.0]`** — Pure-Rust `/dev/fuse` **Online-Only** sync mode, `0 B`-when-idle chunked LRU hydration cache, thumbnailer/indexer anti-storm guard, atomic-save file ID preservation, and opt-in file-manager badges (`Dolphin`, `Nautilus`, `Nemo`, `Caja`, `Thunar`).
- **`[0.2.0]`** — Initial multi-arch (`x86_64` & `aarch64`) AppImage release with split-process zero-GUI-bloat daemon, `.AppImage.home` portable mode, BYOA OAuth 2.0 + `@box/cli` auth, 500K-scale WAL SQLite engine, two-lane chunked delta transfers, and deletion/conflict/read-only safety guardrails.
