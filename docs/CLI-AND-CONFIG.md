# CLI, On-Demand UI & Ignore Rules

[← Back to README](../README.md) · [Installation](INSTALLATION.md) · [Box Auth Setup](BOX-AUTH.md) · [Online-Only & Badges](ONLINE-ONLY-AND-BADGES.md)

Running `OpenBoxSync-<arch>.AppImage` with no arguments starts the background daemon and `StatusNotifierItem` system tray. While it is running, invoke the same `.AppImage` to control the daemon over `<state_root>/run.sock` or open individual UI windows on demand.

---

## 1. Global Options

| Flag | Description |
| :--- | :--- |
| `--home <DIR>` | Override the isolated state directory (also via `OPENBOXSYNC_HOME`, legacy `BOXSYNC_HOME`, `.AppImage.home/`, or default `~/.local/share/openboxsync`) |
| `--no-tray` | Run the daemon without registering a `StatusNotifierItem` tray icon (headless servers / custom setups) |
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

## 3. Daemon Control Commands

Append `--json` to any IPC command for machine-readable output:

```bash
./OpenBoxSync-x86_64.AppImage status
./OpenBoxSync-x86_64.AppImage sync [--root-id <ID>]
./OpenBoxSync-x86_64.AppImage scan [--root-id <ID>]   # Forces immediate local scan (including LowFreqClone roots)
./OpenBoxSync-x86_64.AppImage pause
./OpenBoxSync-x86_64.AppImage resume
./OpenBoxSync-x86_64.AppImage circuit-breaker <approve|restore|skip> [--root-id <ID>]
./OpenBoxSync-x86_64.AppImage update --check          # Check GitHub Releases without downloading
./OpenBoxSync-x86_64.AppImage update [--yes] [--appimage-path <FILE>]
./OpenBoxSync-x86_64.AppImage update [--enable-auto-check | --disable-auto-check]
./OpenBoxSync-x86_64.AppImage update [--skip-version <VER> | --clear-skip-version]
./OpenBoxSync-x86_64.AppImage quit
```

---

## 4. Online-Only Cache, Pinning & Badges Commands

```bash
# Hydration cache inspection & management
./OpenBoxSync-x86_64.AppImage cache status
./OpenBoxSync-x86_64.AppImage cache set [--max-bytes <B> | --max-mb <N> | --max-gb <N>] \
  [--idle-evict-secs <SECS>] [--thumbnailer-guard-bytes <B>]
./OpenBoxSync-x86_64.AppImage cache move <NEW_CACHE_DIR>
./OpenBoxSync-x86_64.AppImage cache empty             # Immediately purges clean unpinned cache to 0 B (aliases: purge, clear)

# Per-file and subfolder pinning inside Online-Only roots
./OpenBoxSync-x86_64.AppImage pin <PATH>...           # Always Keep Offline
./OpenBoxSync-x86_64.AppImage unpin <PATH>...         # Make Online-Only (free clean local space)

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

# File & recursive folder badge inspection and opt-in host integration
./OpenBoxSync-x86_64.AppImage query-badges <PATH>...  # Alias: path-badges
./OpenBoxSync-x86_64.AppImage badges install [--dolphin-plugin-so <PATH>] [--no-refresh-caches]
./OpenBoxSync-x86_64.AppImage badges status
./OpenBoxSync-x86_64.AppImage badges uninstall [--no-refresh-caches]
```

---

## 5. Standalone Diagnostics

These work even when the daemon is not running (and respect `--home <DIR>` / `OPENBOXSYNC_HOME`):

```bash
./OpenBoxSync-x86_64.AppImage health-check
./OpenBoxSync-x86_64.AppImage auth-test [--login] [--refresh] [--provider native|cli] [--cloud-preset standard|govcloud]
```

---

## 6. Ignore Rules & `.boxignore`

- **Built-in ignores (always skipped):**
  - Editor temporary & lock files: `*.swp`, `*~`, `.~lock.*`, `.goutputstream-*`, `*.kate-swp`, `.DS_Store`
  - Windows OS & Microsoft Office metadata/owner-lock files (matched case-insensitively): `desktop.ini`, `thumbs.db`, `ehthumbs.db`, `$recycle.bin`, `system volume information`, `~$*.doc*`, `~$*.xls*`, `~$*.ppt*`, `~$*.vsd*`
  - OpenBoxSync internal transfer, marker & indexer-hint files: `*.boxpart`, `.openboxsync-root`, `..openboxsync-root.tmp.*`, legacy `.boxsync-root`, `..boxsync-root.tmp.*`, `.noindex`
  - Box cloud-only virtual items: `web_link`, `.boxnote`
- **`.git` directories:** Synced by default unless you explicitly ignore them in `.boxignore`.
- **`.boxignore`:** Place a `.boxignore` file at the root of any synced folder using `.gitignore`-style globs, directory suffixes, and negation rules:

```gitignore
# Ignore build outputs and local virtualenvs
target/
node_modules/
.venv/
*.log

# Except keep this one
!important.log
```
