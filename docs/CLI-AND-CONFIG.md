# CLI, On-Demand UI & Ignore Rules

[← Back to README](../README.md) · [Installation](INSTALLATION.md) · [Headless & Server Guide](HEADLESS-LINUX.md) · [Box Auth Setup](BOX-AUTH.md) · [Online-Only & Badges](ONLINE-ONLY-AND-BADGES.md)

Running `OpenBoxSync-<arch>.AppImage` (or standalone `openboxsync`) with no arguments starts the background daemon (plus the `StatusNotifierItem` system tray when a graphical session is active). While it is running, invoke the same binary to control the daemon over `<state_root>/run.sock` or open individual UI windows on demand.

---

## 1. Global Options

| Flag | Description |
| :--- | :--- |
| `--home <DIR>` | Override the isolated state directory (also via `OPENBOXSYNC_HOME`, legacy `BOXSYNC_HOME`, `.AppImage.home/`, or default `~/.local/share/openboxsync`) |
| `--headless` | Run strictly headless (disables D-Bus tray, desktop notifications, and automatic `--ui` launches; also enabled via `OPENBOXSYNC_HEADLESS=1` or automatically when `DISPLAY` & `WAYLAND_DISPLAY` are unset) |
| `--system` | Use the isolated multi-user system backup profile (`/var/lib/openboxsync`, `OPENBOXSYNC_SYSTEM=1`) |
| `--log-format <FMT>` | Daemon log output format: `compact` (default) or `json` (structured single-line JSON; also `OPENBOXSYNC_LOG_FORMAT`) |
| `--max-upload-kbps <KBPS>` | Cap upload bandwidth in KiB/s (`0` = unlimited) |
| `--max-download-kbps <KBPS>` | Cap download bandwidth in KiB/s (`0` = unlimited) |
| `--low-freq-interval-secs <S>` | Periodic local disk scan interval in seconds for `LowFreqClone` and `BackupUploadOnly` roots |
| `--no-tray` | Run the daemon without registering a `StatusNotifierItem` tray icon |
| `--no-notifications` | Disable FreeDesktop desktop notifications |
| `--no-ui-on-startup` | Do not automatically launch `--ui` on first-run setup or recovery states |
| `--debounce-ms <MS>` | Local `inotify` write-settle debounce window in milliseconds (default: `1500`) |
| `--version` | Print version information |

---

## 2. On-Demand GUI Windows (`--ui`)

Each `--ui` window runs inside the short-lived `openboxsync-ui` helper process and exits completely when closed, releasing 100% of GUI/GPU RAM:

```bash
./OpenBoxSync-x86_64.AppImage --ui --setup       # Guided First-Run & Auth Setup Wizard
./OpenBoxSync-x86_64.AppImage --ui --folders     # Selective Sync Tree, Online-Only, Cache & Badges
./OpenBoxSync-x86_64.AppImage --ui --adopt       # Interactive In-Place Folder Adoption Wizard
./OpenBoxSync-x86_64.AppImage --ui --conflicts   # >= 500 MB Conflict Resolver
./OpenBoxSync-x86_64.AppImage --ui --recovery    # Mount / Machine-ID / Circuit-Breaker Recovery
```

---

## 3. Daemon Control, Headless Lifecycle & Service Commands

Append `--json` to any command for machine-readable scripting output:

```bash
# Status, monitoring exit codes (0=OK, 2=unreachable, 3=setup/auth, 4=recovery, 5=conflicts) & Prometheus metrics
./OpenBoxSync-x86_64.AppImage status [--check] [--email-on-failure] [--alert-cmd <CMD>] [--metrics] [--json]
./OpenBoxSync-x86_64.AppImage [--system] metrics status [--json]
./OpenBoxSync-x86_64.AppImage [--system] metrics enable [--output <PATH.prom> | --default-output] [--json]
./OpenBoxSync-x86_64.AppImage [--system] metrics disable [--json]
./OpenBoxSync-x86_64.AppImage [--system] metrics show

# Verified error-alert emails & persistent daily reminders (HTTPS Email API, SMTP over TLS, or sendmail)
# Recommended for servers/universities (port 443, zero SMTP): Resend (`onboarding@resend.dev` -> signup email) or Brevo
./OpenBoxSync-x86_64.AppImage alerts setup --to <EMAIL> --from onboarding@resend.dev --transport http --http-provider resend --send-code
# Personal Gmail (16-char Google App Password with 2-Step Verification; Microsoft 365 SSO accounts usually block SMTP AUTH)
./OpenBoxSync-x86_64.AppImage alerts setup --to <EMAIL[,EMAIL2]> --transport smtp --preset gmail --smtp-user <GMAIL> --smtp-pass-stdin --send-code
# Local/campus SMTP relay on 127.0.0.1:25 (prefer this over `--transport sendmail` under `--system` ProtectSystem=strict)
./OpenBoxSync-x86_64.AppImage alerts setup --to <EMAIL> --from <SENDER> --transport smtp --preset local-relay --send-code
./OpenBoxSync-x86_64.AppImage alerts verify <6-DIGIT-CODE> [--recipient <EMAIL>] [--resend] [--json]
./OpenBoxSync-x86_64.AppImage alerts status [--json]
./OpenBoxSync-x86_64.AppImage alerts test [--json]
./OpenBoxSync-x86_64.AppImage alerts incidents [--all] [--limit 50] [--json]
./OpenBoxSync-x86_64.AppImage alerts ack <INCIDENT_KEY> [--for 7d | --until-changed] [--json]

# Weekly & on-demand Backup Status Reports (defaults to Monday 07:00 local time once alert email is verified)
./OpenBoxSync-x86_64.AppImage report show [--json]
./OpenBoxSync-x86_64.AppImage report send [--json]
./OpenBoxSync-x86_64.AppImage report schedule [--enable|--disable] [--day mon..sun] [--time HH:MM] [--json]

# Non-interactive setup & remote Box directory listing
./OpenBoxSync-x86_64.AppImage setup [--default-root <DIR>] [--sync-box-folder-id <ID>] [--mode <MODE>]
./OpenBoxSync-x86_64.AppImage ls [<BOX_FOLDER_ID>] [--all] [--limit 200] [--json]

# Sync root management (`active-two-way`, `low-freq-clone`, `online-only`, `backup-upload-only`)
./OpenBoxSync-x86_64.AppImage roots list [--json]
./OpenBoxSync-x86_64.AppImage roots add --box-folder-id <ID> --path <DIR> [--mode <MODE>]
./OpenBoxSync-x86_64.AppImage roots set-mode <ID_OR_PATH> <MODE>
./OpenBoxSync-x86_64.AppImage roots set-priority <ID_OR_PATH> <high|normal|low>
./OpenBoxSync-x86_64.AppImage roots set-delete-policy <ID_OR_PATH|all> <mirror|smart|smart:MAX:PCT%|limit:N|unlimited|keep-on-box>
./OpenBoxSync-x86_64.AppImage roots set-oversized-policy <ID_OR_PATH_OR_NAME|all> <skip|split|split:SIZE> [--part-size <SIZE>] [--json]
./OpenBoxSync-x86_64.AppImage roots set-name-policy <ID_OR_PATH_OR_NAME|all> <skip|safe-map> [--json]
./OpenBoxSync-x86_64.AppImage roots move <ID_OR_PATH> <NEW_DIR> [--as-override] [--no-move-files]
./OpenBoxSync-x86_64.AppImage roots remove <ID_OR_PATH> [--dirty-policy abort|upload|discard]
./OpenBoxSync-x86_64.AppImage deselect-subtree <PATH> [--root-id <ID>] [--dirty-policy abort|upload|discard]
./OpenBoxSync-x86_64.AppImage include-subtree --root-id <ID> <REL_PATH>

# Sync, scan, pause/resume, bandwidth limits & systemd service management
./OpenBoxSync-x86_64.AppImage sync [--root-id <ID>]
./OpenBoxSync-x86_64.AppImage scan [--root-id <ID>]   # Forces immediate local scan (including LowFreqClone & BackupUploadOnly)
./OpenBoxSync-x86_64.AppImage pause
./OpenBoxSync-x86_64.AppImage resume
./OpenBoxSync-x86_64.AppImage bandwidth status [--json]
./OpenBoxSync-x86_64.AppImage bandwidth set [--max-upload-kbps <N>] [--max-download-kbps <N>] [--low-freq-interval-secs <S>] [--unlimited] \
  [--schedule-enable | --schedule-disable] \
  [--metered ignore|throttle|pause] [--metered-upload-kbps <N>] [--metered-download-kbps <N>] \
  [--on-battery ignore|throttle|pause] [--on-battery-upload-kbps <N>] [--on-battery-download-kbps <N>] \
  [--low-battery ignore|throttle|pause] [--low-battery-pct <5..95>] [--low-battery-upload-kbps <N>] [--low-battery-download-kbps <N>]
./OpenBoxSync-x86_64.AppImage bandwidth schedule list [--json]
./OpenBoxSync-x86_64.AppImage bandwidth schedule add [--preset work-hours|overnight-unlimited | --days every-day|weekdays|weekends --start HH:MM --end HH:MM [--upload-kbps <N>] [--download-kbps <N>] [--pause]] [--label <NAME>] [--json]
./OpenBoxSync-x86_64.AppImage bandwidth schedule remove <INDEX> [--json]
./OpenBoxSync-x86_64.AppImage bandwidth schedule clear [--json]
./OpenBoxSync-x86_64.AppImage service install [--start] [--with-watchdog] [--watchdog-interval-secs 300] [--prometheus-metrics] [--metrics-output <PATH.prom>] [--print-only] [--no-systemctl]
./OpenBoxSync-x86_64.AppImage service status [--json]
./OpenBoxSync-x86_64.AppImage service uninstall [--no-systemctl]

# One-way verified disaster-recovery restore & opt-in split backup reassembly
./OpenBoxSync-x86_64.AppImage restore --box-folder-id <ID> --to <DIR> [--prefix <SUBPATH>] [--dry-run | --verify-only] [--overwrite] [--json]
./OpenBoxSync-x86_64.AppImage restore-split <LOCAL_SPLIT_DIR | box:FOLDER_ID> [-o <FILE_OR_DIR>] [--verify-only] [--overwrite] [--json]

# Conflicts, safety recovery & mass-delete circuit breaker
./OpenBoxSync-x86_64.AppImage conflicts list [--json]
./OpenBoxSync-x86_64.AppImage conflicts resolve <BOX_FILE_ID_OR_PATH> --choice <keep-local|keep-box|keep-both>
./OpenBoxSync-x86_64.AppImage recovery status [--json]
./OpenBoxSync-x86_64.AppImage recovery apply <accept-new-machine-id|relink-root|recreate-root-marker|disable-root|revalidate|clear-circuit-breaker> [--root-id <ID>] [--new-path <DIR>]
./OpenBoxSync-x86_64.AppImage circuit-breaker <status|approve|restore|skip> [--root-id <ID>] [--json]

# Settings portability, privacy-safe diagnostics & searchable activity history
./OpenBoxSync-x86_64.AppImage config export <PROFILE.json> [--json]
./OpenBoxSync-x86_64.AppImage config import <PROFILE.json> [--dry-run] [--no-roots] [--json]
./OpenBoxSync-x86_64.AppImage diagnostics export <REPORT.zip> [--include-perf] [--json]
./OpenBoxSync-x86_64.AppImage activity [--filter all|uploads|downloads|errors|skipped] [--search <TEXT>] [--limit 100] [--retry-failed] [--root-id <ID>] [--json]

# Cross-platform self-update (AppImage, standalone Linux headless .tar.gz, Windows .zip) & shutdown
./OpenBoxSync-x86_64.AppImage update --check          # Check GitHub Releases without downloading
./OpenBoxSync-x86_64.AppImage update [--yes] [--binary-path <FILE> | --appimage-path <FILE>]
./OpenBoxSync-x86_64.AppImage update [--enable-auto-check | --disable-auto-check]
./OpenBoxSync-x86_64.AppImage update [--skip-version <VER> | --clear-skip-version]
./OpenBoxSync-x86_64.AppImage quit
```

### Opt-In Oversized-File Splitting (`BackupUploadOnly` Roots)

By default (`skip`), files larger than your Box account's single-file upload limit (`max_upload_size`) are skipped and logged. On read-only `BackupUploadOnly` roots only, you can opt into streaming split backups via `roots set-oversized-policy` (or the inline toggle inside **My Folders**):

- **Adaptive sizing & `0 B` temp disk usage:** Streams directly from the source file into `<name>.openboxsync-split/` on Box (`part_0001.bin`…, plain-text `RESTORE.txt`, and atomic last-uploaded `MANIFEST.json`). Part size adapts automatically to `<= 50%` of your Box account's live `max_upload_size` bounded to `[64 MiB, 25 GiB]` (optional `--part-size <SIZE>` override `>= 1 MiB`, auto-clamped to `<= 80%`), and steps down dynamically if a shared-folder owner enforces a tighter cap.
- **Automatic & standalone recovery:** `openboxsync restore` automatically detects and streams committed `.openboxsync-split/` folders back into their original files with SHA-256 verification. Standalone `openboxsync restore-split` rejoins or `--verify-only` checks either a downloaded local `.openboxsync-split/` directory (no Box login or SQLite database needed) or a remote `box:<FOLDER_ID>`.
- **Automatic retry on opt-in:** Switching a backup root from `skip` to `split` automatically clears prior `file_size_limit_exceeded` skips and invalidates affected backup checkpoints so oversized files are uploaded on the next scan.

### Opt-In Safe Filename Mapping & Security-Filter Wrapping (`BackupUploadOnly` Roots)

By default (`skip`), files and folders with Box-forbidden names (trailing spaces, non-BMP 4-byte emoji/Unicode, newlines/control characters, backslashes, `> 255` characters), case-only Linux sibling collisions (`report.pdf` and `Report.pdf` in the same directory), or Box edge security-filter (`403` HTML WAF) payload blocks are skipped and logged. On read-only `BackupUploadOnly` roots only, you can opt into deterministic safe mapping via `openboxsync roots set-name-policy <ID|PATH|all> safe-map [--json]` (or the **Box-incompatible names** inline toggle inside **My Folders**; portable via `config export` / `config import`):

- **Zero-clutter per-folder sidecar (`.openboxsync-namemap.json`):** Mapped items upload under deterministic Box-safe and Windows-NTFS-safe names (`<sanitized_stem>.obs-name-<8hex>[.<ext>]`), both proactively and reactively if Box returns an unexpected `HTTP 400 item_name_invalid` / `item_name_too_long`. OpenBoxSync writes a compact `schema_version: 1` `.openboxsync-namemap.json` sidecar **only** inside Box folders that contain `>= 1` mapped or wrapped child item (normal folders receive zero extra files or API calls). When the last mapped/wrapped child is removed, the sidecar is trashed automatically; existing non-OpenBoxSync user files named `.openboxsync-namemap.json` are never overwritten.
- **Reactive `403 Security Filter` gzip wrapping:** When Box's edge security filter (WAF) blocks a legitimate source/text file upload with an HTML `403 Forbidden` (not a genuine read-only folder permission denial), `safe-map` automatically streams the file through standard `gzip` compression (`<sanitized>.obs-waf-<8hex>.gz`, with an RFC 1951 Fixed-Huffman guard so tiny/incompressible files never leak raw plaintext stored blocks) and records `content_encoding: "gzip"`, `original_size`, `original_sha256`, and `original_sha1` in `.openboxsync-namemap.json`. If even the wrapped upload is blocked, OpenBoxSync stops cleanly without retrying in a loop.
- **Composes with oversized-file splitting:** When a mapped file is also larger than Box's upload limit on a root with `split` enabled, it is stored as `<mapped_name>.openboxsync-split/` and recorded under that split folder key in `.openboxsync-namemap.json`, so `openboxsync restore` both reassembles and restores the exact original filename in one pass.
- **SQLite-free disaster recovery & cross-platform safety:** `openboxsync restore` automatically reads `.openboxsync-namemap.json` directly from Box (no SQLite state required), transparently decompresses and SHA-256/SHA-1-verifies `.obs-waf-*.gz` files back to their exact original bytes and filenames (also usable manually with standard `gunzip`), restores exact original filenames on Linux for trailing spaces, emoji, embedded newlines, and mixed-case siblings, strictly rejects path-traversal entries (`""`, `.`, `..`, `/`, `\0`), and falls back deterministically to the Box-safe name (stripping `.gz` on wrapped files) with an explicit warning for literal-backslash (`\`) names and Windows/case-insensitive NTFS incompatibilities.
- **Automatic retry on opt-in & non-destructive revert:** Switching from `skip` to `safe-map` (and upgrading a daemon that already has `safe-map` enabled) automatically clears prior `invalid_name`, `case_collision`, and pre-wrap `403 Security Filter` rejections and selectively invalidates affected backup checkpoints so those files back up on the next scan. Genuine read-only folder `403` errors are never touched. Switching back from `safe-map` to `skip` leaves already backed-up mapped and wrapped items intact and updatable in place.
- **Scope boundary:** `safe-map` does **not** bypass genuine read-only Box folder `403` permissions or raw non-UTF-8 POSIX byte filenames.

---

## 4. Online-Only Cache, Pinning & Badges Commands

```bash
# Hydration cache inspection & management
./OpenBoxSync-x86_64.AppImage cache status
./OpenBoxSync-x86_64.AppImage cache set [--max-bytes <B> | --max-mb <N> | --max-gb <N>] \
  [--idle-evict-secs <SECS>] [--thumbnailer-guard-bytes <B>]
./OpenBoxSync-x86_64.AppImage cache move <NEW_CACHE_DIR>
./OpenBoxSync-x86_64.AppImage cache empty             # Immediately purges clean unpinned cache to 0 B (aliases: purge, clear)

# Smart Keep Offline / Make Online-Only (works on Online-Only items & synced subfolders; pass --notify for desktop feedback)
./OpenBoxSync-x86_64.AppImage pin [--notify] <PATH>...     # Always Keep Offline (pins Online-Only items or restores carved-out subfolders)
./OpenBoxSync-x86_64.AppImage unpin [--notify] <PATH>...   # Make Online-Only (unpins Online-Only items or converts synced subfolders to 0 B)

# In-place folder adoption (zero-transfer linking for existing local Box directories)
./OpenBoxSync-x86_64.AppImage adopt <LOCAL_DIR> --box-folder-id 0 --dry-run
./OpenBoxSync-x86_64.AppImage adopt <LOCAL_DIR> --box-folder-id 0 \
  --mode active-two-way \
  --policy smart-recommended \
  [--include-absent-top-folders] \
  [--override "<REL_PATH>=<ACTION>"]... \
  [--confirm-mass-remote-delete]

# Subfolder Online-Only (0 B) carve-outs, restore to local sync & smart mount rename
./OpenBoxSync-x86_64.AppImage make-online-only <SUBFOLDER_PATH>
./OpenBoxSync-x86_64.AppImage restore-local <ONLINE_ONLY_SUBFOLDER_PATH>
./OpenBoxSync-x86_64.AppImage rename-root <ROOT_ID_OR_PATH> <NEW_NAME> [--new-parent <DIR>]

# One-click Box link sharing & opening items on the Box website (0 B download on Online-Only; auto-uploads unsynced edits first)
./OpenBoxSync-x86_64.AppImage share-link [--access open|company|collaborators] [--no-clipboard] [--notify] [--json] -- <PATH>...
./OpenBoxSync-x86_64.AppImage open-web [--no-browser] [--notify] [--json] -- <PATH>...
./OpenBoxSync-x86_64.AppImage share default-access [open|company|collaborators] [--json]

# File & recursive folder badge inspection and opt-in host integration
./OpenBoxSync-x86_64.AppImage query-badges <PATH>...  # Alias: path-badges
./OpenBoxSync-x86_64.AppImage badges install [--all] [--dolphin-plugin-so <PATH>] [--no-refresh-caches]
./OpenBoxSync-x86_64.AppImage badges status [--json]
./OpenBoxSync-x86_64.AppImage badges uninstall [--no-refresh-caches] [--unregister-cloud-roots]
```

---

## 5. Standalone Diagnostics

These work even when the daemon is not running (and respect `--home <DIR>` / `OPENBOXSYNC_HOME`):

```bash
./OpenBoxSync-x86_64.AppImage health-check
./OpenBoxSync-x86_64.AppImage auth-test [--login] [--manual-code] [--auth-code <URL_OR_CODE>] \
  [--refresh] [--provider native|cli|ccg|jwt] [--subject-type enterprise|user] [--subject-id <ID>] \
  [--jwt-config <FILE>] [--as-user <USER_ID>] [--cloud-preset standard|govcloud]
```

---

## 6. Ignore Rules, Presets, `.boxignore` & Noisy Folder Advisor

OpenBoxSync evaluates ignore rules identically across local disk sync (`ActiveTwoWay` / `LowFreqClone`), In-Place Folder Adoption (`adopt`), and `OnlineOnly` FUSE mounts in layered order (later layers can refine or override earlier user layers with `!pattern`):

1. **Protected built-in safety rules (always active, cannot be negated):**
   - OpenBoxSync internal transfer, marker & indexer-hint files: `*.boxpart`, `.openboxsync-root`, `..openboxsync-root.tmp.*`, legacy `.boxsync-root`, `..boxsync-root.tmp.*`, `.obs-case-tmp-*`, `.obs-adopt-dl-*`, `.noindex`
   - Editor temporary & lock files: `*.swp`, `*~`, `.~lock.*`, `.goutputstream-*`, `*.kate-swp`, `.DS_Store`
   - Windows OS & Microsoft Office metadata/owner-lock files (matched case-insensitively): `desktop.ini`, `thumbs.db`, `ehthumbs.db`, `$recycle.bin`, `system volume information`, `~$*.doc*`, `~$*.xls*`, `~$*.ppt*`, `~$*.vsd*`
   - Box cloud-only virtual items: `web_link`, `.boxnote`
2. **Toggleable global preset packs (off by default — enable in `Settings → Ignored Files` or via CLI):**
   - `python_ml_caches` (`python`): `__pycache__/`, `*.py[cod]`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.ipynb_checkpoints/`, `.venv/`, `venv/`
   - `build_outputs` (`build`): `target/`, `node_modules/`, `dist/`, `build/`, `out/`, `bin/Debug/`, `bin/Release/`, `obj/`, `*.o`, `*.so`, `*.class`
   - `ide_metadata` (`ide`): `.idea/`, `.vscode/`, `.vs/`, `*.iml`, `.project`, `.classpath`, `.settings/`
   - `logs_and_temp` (`logs`): `*.log`, `*.tmp`, `*.temp`, `*.bak`, `*.orig`, `tmp/`, `logs/`
   - `git_repositories` (`git`): `.git/` *(synced by default unless enabled or added to `.boxignore`)*
   - `env_and_system_caches` (`server`, `conda`, `caches`): `miniconda3/`, `anaconda3/`, `mambaforge/`, `miniforge3/`, `micromamba/`, `.conda/`, `**/.pixi/`, standard [Cache Directory Tagging](https://bford.info/cachedir/) (`CACHEDIR.TAG` signature), auto-detected custom-named Python virtual environments (`pyvenv.cfg`), Conda/Mamba environments (`conda-meta/`), Singularity/Apptainer container caches & temps (`singularity_tmp/`, `apptainer_tmp/`), non-source `pip --target` install directories, R (`**/renv/library/`, `**/.renv/`) and Julia (`**/.julia/{compiled,artifacts,logs}/`) caches, and relocated Docker Engine data-roots (`engine-id` + runtime subdirs or `overlay2/` + `image/` + `containers/`, all overridable via `!dir/` in `.boxignore`), `.cache/`, `.vscode-server/`, `.antigravity-server/`, `.antigravity-hub-server/`, `.cursor-server/`, sync-client caches (`**/.dropbox.cache/`, `.dropbox-dist/`), reinstallable desktop IDE extension binaries (`**/.vscode/extensions/`, `**/.vscode-insiders/extensions/`, `**/.cursor/extensions/`, `**/.windsurf/extensions/`, `**/.antigravity/extensions/`), package & module stores (`.pnpm-store/`, `.npm/`, `**/.yarn/cache/`, `**/.bun/install/cache/`, `**/go/pkg/mod/`, `**/.cargo/registry/{cache,src}/`, `**/.cargo/git/`, `**/.gradle/caches/`, `**/.m2/repository/`, `**/.nuget/packages/`, `**/.sbt/boot/`, `**/.ivy2/cache/`), `.Trash-*/`, `lost+found/`, `aquota.user`, `aquota.group`, `snap/`, ephemeral Ubuntu/snapd systemd mount units (`**/systemd/system/snap-*.mount`, `**/systemd/system/*.wants/snap-*.mount`), user trash (`**/.local/share/Trash/`), reinstallable Python/language toolchains (`**/.local/share/uv/python/`, `**/.local/share/uv/cache/`, `**/.local/lib/python*/site-packages/`, `**/.choosenim/toolchains/`, `**/.rustup/toolchains/`, `**/.pyenv/versions/`, `**/.nvm/versions/`, `**/.sdkman/candidates/`), GPU/ML/compiler caches (`**/.nv/ComputeCache/`, `**/.triton/cache/`, `**/.cellpose/models/`, `**/.nimby/`), user container stores (`**/.local/share/docker/`, `**/.local/share/containers/`, `**/.apptainer/cache/`, `**/.singularity/cache/`), Electron/Chromium/Chrome/RStudio/Flatpak/Firefox caches (`**/.config/Code/{Cache,CachedData,CachedExtensionVSIXs,CachedProfilesData,Code Cache,DawnCache,GPUCache,logs}/`, `**/.config/Cursor/{Cache,CachedData,CachedExtensionVSIXs,CachedProfilesData,Code Cache,DawnCache,GPUCache,logs}/`, `**/.config/rstudio/{Cache,Code Cache,DawnCache,GPUCache,Crashpad}/`, `**/.config/cef_user_data/{Cache,Code Cache,GPUCache}/`, `**/.config/{chromium,google-chrome}/{*/Cache,*/Code Cache,*/GPUCache,*/Service Worker/CacheStorage,component_crx_cache,Safe Browsing,ShaderCache,GrShaderCache}/`, `**/.var/app/*/cache/`, `**/.mozilla/firefox/*/cache2/`), plus ephemeral auto-pruned AI-CLI caches & transcripts (`**/.claude/{cache,downloads,file-history,backups,debug,shell-snapshots,session-env,sessions,statsig,todos,paste-cache,telemetry,ide,tasks,state,remote/run,plugins/cache,plugins/marketplaces,plugins/.trash}/`, `**/.claude/{mcp-needs-auth-cache.json,stats-cache.json,scheduled_tasks.lock,.last-cleanup,.last-update-result.json}`, `**/.claude/projects/*/*.jsonl`, `**/.claude/projects/*/*/` with `!**/.claude/projects/*/memory/` preserved, `**/.codex/{sessions,log,tmp,shell_snapshots}/`, `**/.gemini/{tmp,bin,cache,logs}/`, `**/.gemini/antigravity/{scratch,crashes,log,daemon}/`, `**/.gemini/antigravity/brain/*/.system_generated/`, while preserving project `.vscode/*.json`, `Code/User/`, `Cursor/User/`, `go/src/`, `~/.local/bin/`, user `CLAUDE.md`, `settings.json`, `skills/`, `agents/`, `plans/`, `plugins/installed_plugins.json`, Claude `projects/*/memory/`, `config.toml`, `GEMINI.md`, browser bookmarks/profiles, and `.local/share/` app data)
   - `ai_coding_agents` (`ai`, `claude`, `codex`, `gemini`): Focused "Keep Config & Memory, Skip Caches" profile for Claude Code, OpenAI Codex, Gemini/Antigravity, Aider, VS Code, Cursor, and Windsurf (preserves `CLAUDE.md`, `settings.json`, `skills/`, `agents/`, `hooks/`, `projects/*/memory/`, `MEMORY.md`, `config.toml`, `GEMINI.md`, brain artifacts, and `Code/User/`/`Cursor/User/` settings)
   - `scientific_and_data_tools` (`science`, `r`, `julia`, `latex`, `pixi`): Skips reinstallable Conda/Mamba/Pixi/uv environments (plus `CACHEDIR.TAG` and custom venv/Conda/`pip --target` markers), R `renv/library/` & RStudio caches, Julia `compiled/`/`artifacts/`/`packages/`/`logs/`, Singularity/Apptainer temps, and LaTeX build intermediates (`*.aux`, `*.bbl`, `*.fdb_latexmk`, `*.fls`, `*.synctex.gz`, etc.) while keeping `environment.yml`, `renv.lock`, `Project.toml`, `Manifest.toml`, `.tex`, `.bib`, and `.pdf`
   - `local_llm_model_caches` (`llm`, `ollama`, `huggingface`): Opt-in skip for official re-downloadable model hub caches (`**/.ollama/models/`, `**/.lmstudio/models/`, `**/.cache/huggingface/`, `**/.cache/torch/`, `**/.cache/{whisper,clip,timm,kagglehub}/`) — never touches project-local weights or fine-tuned checkpoints
   - `ml_experiment_logs` (`ml-logs`, `wandb`, `mlflow`, `tensorboard`): Opt-in skip for local experiment-tracker logs (`wandb/`, `mlruns/`, `lightning_logs/`, `tensorboard_logs/`, `tb_logs/`, `events.out.tfevents.*`, `ray_results/`)
   - **One-click profile bundles (`openboxsync ignore profile` or Settings → Quick Profile Bundles):** `developer` (`ai_coding_agents` + `python_ml_caches` + `build_outputs` + `logs_and_temp`), `research` (`ai_coding_agents` + `python_ml_caches` + `scientific_and_data_tools` + `build_outputs` + `local_llm_model_caches`), and `server` (`env_and_system_caches` + `ai_coding_agents` + `python_ml_caches` + `scientific_and_data_tools`). Bundles never silently exclude `.git/` or `.env`.
3. **Custom global ignore rules** (`openboxsync ignore add <PATTERN>`)
4. **Per-folder ignore rules** (`openboxsync ignore add <PATTERN> --root-id <ID>`)
5. **`.boxignore` files** inside synced folders

> **Safe, non-destructive untracking:** Adding a new ignore rule or preset (or adding rules to `.boxignore`) stops syncing matching items immediately **without deleting files on your PC or on Box** and without crawling remote Box folders.

### CLI Ignore & Folder Advisor Commands

```bash
# Inspect active presets, global rules, per-folder rules, and .boxignore files
./OpenBoxSync-x86_64.AppImage ignore list [--root-id <ID>] [--json]

# Enable or disable curated ignore preset packs, or apply a 1-click profile bundle
./OpenBoxSync-x86_64.AppImage ignore preset
./OpenBoxSync-x86_64.AppImage ignore preset ai_coding_agents --enable
./OpenBoxSync-x86_64.AppImage ignore preset build_outputs --disable
./OpenBoxSync-x86_64.AppImage ignore profile
./OpenBoxSync-x86_64.AppImage ignore profile research --apply

# Export tiny secret-free machine reconstruction recipes (Conda, pip, R, Julia, IDE extensions, Git remotes, OS packages)
./OpenBoxSync-x86_64.AppImage recipe export ~/Box/machine-recipes/$(hostname) [--scan-git ~/projects] [--dry-run] [--json]

# Add or remove global or per-folder ignore patterns (including `!` keep overrides)
./OpenBoxSync-x86_64.AppImage ignore add "*.pyc"
./OpenBoxSync-x86_64.AppImage ignore add "build/"
./OpenBoxSync-x86_64.AppImage ignore add "!important.log" --root-id 1
./OpenBoxSync-x86_64.AppImage ignore remove "build/"

# Test whether a path is ignored and preview matching tracked items before saving
./OpenBoxSync-x86_64.AppImage ignore test "ProjectA/build/app.bin" --root-id 1
./OpenBoxSync-x86_64.AppImage ignore test "logs/app.log" --root-id 1 --pattern "*.log"

# Read-only disk audit: spot tiny-file storms, .gitignore heavy-dir overlaps & unignored caches before syncing
./OpenBoxSync-x86_64.AppImage ignore audit [<ROOT_ID_OR_PATH>] [--top 15] [--max-entries 2000000] [--depth 4] [--min-files 1000] [--print-rules] [--json]

# Explicit opt-in: apply qualifying heavy `.gitignore`-matched folder rules (`/<folder>/`) to a configured sync root
# (dry-run by default; never proposes `.env` or secret/credential folders)
./OpenBoxSync-x86_64.AppImage ignore audit <ROOT_ID_OR_NAME> --min-files 1000 --apply-gitignored

# Scan local SQLite in < 50 ms (with deep dominance drill-down & tiny-file pacing hints) to spot heavy, high-file-count, or cache/build subfolders
./OpenBoxSync-x86_64.AppImage analyze-root [<ROOT_ID_OR_PATH>] [--limit 20] [--json]
```

> **Built-in Linux `/etc` secret protection:** Whenever a sync or backup root points to Linux `/etc`, OpenBoxSync automatically excludes `/shadow`, `/shadow-`, `/gshadow`, `/gshadow-`, `/ssh/ssh_host_*_key`, `/ssl/private/`, `/security/opasswd`, and `/security/opasswd.old` while keeping normal config files and `.pub` keys (overridable via explicit `!negation` rules if desired).

### `.boxignore` File Example

Place a `.boxignore` file inside any synced folder using `.gitignore`-style globs, directory suffixes, anchored paths, and `!` negation rules:

```gitignore
# Ignore build outputs and local virtualenvs
target/
node_modules/
.venv/
*.log

# Except keep this one
!important.log
```
