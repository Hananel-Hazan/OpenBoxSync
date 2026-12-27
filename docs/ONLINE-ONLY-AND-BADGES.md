# Online-Only Virtual Files, Hydration Cache & File Manager Badges

[← Back to README](../README.md) · [Installation](INSTALLATION.md) · [Box Auth Setup](BOX-AUTH.md) · [CLI & Config](CLI-AND-CONFIG.md)

---

## 1. Sync Modes at a Glance

OpenBoxSync lets you pick the right trade-off per Box folder in `--ui --folders`:

| Sync Mode | Local Disk Usage | Local Change Detection | Best For |
| :--- | :--- | :--- | :--- |
| **`ActiveTwoWay`** | Full local copy | Real-time `inotify` watches + live Box events | Active projects, notes, and folders you edit daily |
| **`LowFreqClone` ("Clone")** | Full local copy | Live Box events + 24-hour local scan (or manual `scan` / *Sync Now*) | Large archives you want offline without spending kernel `inotify` watches |
| **`OnlineOnly` ("On-Demand")** | **`0 B` at rest** (unpinned) | Live Box events + on-demand `/dev/fuse` streaming | Multi-gigabyte folders, media libraries, and reference archives |

Switching an existing folder between `ActiveTwoWay` / `LowFreqClone` and `OnlineOnly` checks for unsynced local edits first so nothing gets lost during the transition.

---

## 2. Online-Only Mode & Zero-At-Rest Hydration Cache

Any selected folder can be set to **`Online-Only (On-Demand)`** using OpenBoxSync's native pure-Rust `/dev/fuse` virtual filesystem (requires `/dev/fuse` and `fusermount3`, typically provided by your distro's `fuse3` package):

- **`0 B` local disk usage at rest:** Unpinned files show their real cloud byte size in `ls -lh` and file managers while occupying `st_blocks = 0` (`du -sh` reports `0B`), and write zero unpinned rows to SQLite.
- **Chunked LRU streaming (`4 MiB` blocks):** Opening a file fetches only the requested `4 MiB` byte ranges (`Range` + `If-Range`) within your **Max Cache Size** (`max_cache_bytes`). You can seamlessly stream a file larger than the cache cap (for example, an `8 GB` video or dataset inside a `2 GB` cache limit) without running out of space.
- **Automatic idle clean-up (`0 B` when idle):** Once files are closed, clean unpinned blocks older than **Idle Clean-Up Timeout** (`idle_evict_secs`, default `300s`) are automatically swept back to **`0 bytes`**. You can also flush immediately via **Empty Cache Now** in the UI or `openboxsync cache empty`.
- **Configurable cache location:** Defaults to `<state_root>/hydration-cache/` (inside `.AppImage.home/` in portable mode, or `~/.local/share/openboxsync/` in standard mode). Move it live to another drive via the UI picker or `openboxsync cache move <DIR>`—OpenBoxSync rejects any cache path that overlaps a sync folder.
- **Dirty-edit lock:** Files you modify are staged copy-on-write and locked in SQLite against LRU pressure, idle sweeps, Wi-Fi drops, and restarts until Box confirms the upload (and if a shared folder turns out to be `403` read-only, your edits are preserved as `<stem> (read-only local copy YYYY-MM-DD <host>).<ext>`).
- **Editor atomic-save preservation:** Editors that save via temp-file rename (`rename(tmp, target)`, such as Kate, LibreOffice, and GIO/GTK apps) update the existing Box file ID as a new version—preserving Box version history and shared links—while keeping temporary/lock files strictly local.
- **Thumbnailer & indexer download-storm guard:** Background desktop crawlers (`kioworker`, `kio_thumbnail`, `baloo_file_extractor`, `tumblerd`, `tracker-extract-3`, `localsearch-extractor`, `ffmpegthumbnailer`, `totem-video-thumbnailer`, `gsf-office-thumbnailer`, `updatedb`, `plocate`) are automatically blocked from triggering giant downloads on unpinned files above the **Thumbnailer Guard** threshold (default `2 MiB`).

### Pinning Files & Subfolders (*Always Keep Offline* / *Make Online-Only*)

Keep specific files or folders available offline, or free local space by switching items to Online-Only:

- **GUI:** Toggle *Keep Offline* / *Make Online-Only* in `openboxsync --ui --folders`.
- **File Manager:** Right-click *OpenBoxSync* once opt-in badges & menus are enabled to access **Copy Box Link**, **Open on Box Website**, **Keep on This PC (Offline)**, **Keep Online-Only (0 B Here)**, **Unsync from This PC (Keep on Box)**, **Show Unsynced Box Folders Here...**, **Refresh from Box**, and **Open OpenBoxSync Folders & Cache...** across Dolphin, Nautilus, Nemo, Caja, Thunar, and Windows File Explorer. Sharing an `OnlineOnly` file copies or creates its Box link with **0 B** file-content download (automatically uploading any brand-new or edited file first before creating the link, and preserving existing private links without weakening their access level).
- **CLI:**
  ```bash
  ./OpenBoxSync-x86_64.AppImage pin ~/Box/Archive/important.pdf ~/Box/Archive/Papers
  ./OpenBoxSync-x86_64.AppImage unpin ~/Box/Archive/important.pdf
  ```
  `pin` pins items inside Online-Only folders (or restores a carved-out Online-Only subfolder back to local sync); `unpin` unpins items inside Online-Only folders (or converts a clean synced subfolder to `0 B` Online-Only). Pass `--notify` to show a desktop notification summarizing the result.
- **Extended attributes (`xattr`):**
  ```bash
  setfattr -n user.openboxsync.pin -v 1 ~/Box/Archive/important.pdf
  setfattr -n user.openboxsync.pin -v 0 ~/Box/Archive/important.pdf
  getfattr -n user.openboxsync.status ~/Box/Archive/important.pdf
  ```

### Managing the Hydration Cache from CLI

```bash
./OpenBoxSync-x86_64.AppImage cache status
./OpenBoxSync-x86_64.AppImage cache set --max-gb 4 --idle-evict-secs 300
./OpenBoxSync-x86_64.AppImage cache move /mnt/fast-nvme/openboxsync-cache
./OpenBoxSync-x86_64.AppImage cache empty
```

### Subfolder `Online-Only (0 B)` Carve-Outs & Smart Rename

You do not have to choose between an all-local `~/Box` folder and an all-FUSE `~/Box` folder. Inside any locally synced `ActiveTwoWay` or `LowFreqClone` root, you can carve out individual heavy subfolders (such as `~/Box/Archive` or `~/Box/Projects/RawVideo`) into `0 B` `Online-Only` FUSE mounts while keeping sibling folders (`~/Box/Work`, `~/Box/Notes`) as native offline Linux files readable even when the daemon is stopped:

- **Convert a subfolder to Online-Only (`0 B`):** Pre-verifies zero unsynced local edits (including `LeaveAlone` / `.boxignore`d files), registers parent exclusions (`BoxItemId` + `RelPath`), unlinks clean local copies, vacuums SQLite, and mounts `fuse.openboxsync` right in place:
  ```bash
  ./OpenBoxSync-x86_64.AppImage make-online-only ~/Box/Archive
  ```
- **Restore a subfolder back to native local sync:** Verifies zero unsynced staged edits, unmounts FUSE cleanly, removes the carve-out root and parent exclusions, re-hydrates files onto native Linux disk, and re-attaches `inotify` watches:
  ```bash
  ./OpenBoxSync-x86_64.AppImage restore-local ~/Box/Archive
  ```
- **Smart Rename / Move for Online-Only mounts:** Linux forbids `mv` directly on an active FUSE mountpoint (`EBUSY`). Use **Rename / Move...** in `--ui --folders` or `rename-root` to atomically unmount, update Box, rename or relocate the local mountpoint & parent exclusions, and remount:
  ```bash
  ./OpenBoxSync-x86_64.AppImage rename-root ~/Box/Archive ColdArchive
  ./OpenBoxSync-x86_64.AppImage rename-root ~/Box/ColdArchive ColdArchive --new-parent /mnt/external
  ```
  Remote folder renames, moves, and deletions on Box are also auto-healed live from `/2.0/events`.

You can also trigger **Make Online-Only (`0 B`)**, **Restore Local Sync**, and **Rename / Move...** directly from `openboxsync --ui --folders`, the post-adoption disk-space breakdown, or the opt-in file manager right-click menus.

---

## 3. Opt-In Cross-Desktop File & Directory Badges

Status badges roll up recursively from child files to parent directories across **all** sync modes (`OnlineOnly`, `ActiveTwoWay`, and `LowFreqClone`) in precedence order:

> `🔄 Syncing` → `⚠️ Error` → `⛅ Partial Offline` / `✅ Offline` → `☁️ Online-Only`

Badges are always visible inside `openboxsync --ui --folders`. Host file-manager integrations are **strictly opt-in** and **zero-leftover removable**:

```bash
# Opt in to host file-manager badges & right-click menus for detected file managers on this PC
# (pass --all to install integrations for all five Linux file managers regardless of detection)
./OpenBoxSync-x86_64.AppImage badges install [--all]
./OpenBoxSync-x86_64.AppImage badges status

# Cleanly remove 100% of OpenBoxSync-managed plugins, emblems, and menus (including GIO emblems)
./OpenBoxSync-x86_64.AppImage badges uninstall
```

By default, `badges install` installs integrations **only for file managers detected on your computer**, keeping unused desktop directories completely untouched. When badges are enabled, OpenBoxSync's startup self-healing automatically detects newly installed file managers or newly added Python bindings (`python3-nautilus`, `nemo-python`, `python3-caja`) and updates your integrations on the next launch. All non-KDE Python extensions watch `~/.config/openboxsync/badges.json` via GLib's event-driven `Gio.FileMonitor` for instant live badge refreshes with `0%` idle CPU, clear stale `"syncing"` icons cleanly if the daemon stops, and install a matching `openboxsync.svg` icon alongside cross-theme verified menu icons (`Adwaita`, `Yaru`, `Mint-Y`, `MATE`, `Elementary-Xfce`, and `Breeze`).

| File Manager | Installed Files (under your real `$HOME`) | Prerequisites & Notes |
| :--- | :--- | :--- |
| **KDE Plasma 6 Dolphin** *(Primary daily-tested setup)* | `~/.local/lib/qt6/plugins/kf6/overlayicon/openboxsync-dolphin-badges.so` (`KF6` `KOverlayIconPlugin`), `~/.local/share/kio/servicemenus/openboxsync.desktop`, user `QT_PLUGIN_PATH` env | Restart Dolphin (`dolphin --quit`) after enabling so it loads the plugin. *(If using a generic Ubuntu 22.04 CI AppImage on a KF6 distro, installing `cmake extra-cmake-modules qt6-base-dev libkf6kio-dev libkf6coreaddons-dev` lets `badges install` compile the native `.so` automatically.)* |
| **GNOME Files (`Nautilus` 3 & 4)** *(Container-verified on Ubuntu 22.04 & 24.04)* | `~/.local/share/nautilus-python/extensions/openboxsync_badges.py` | Install `python3-nautilus` (Ubuntu/Debian) or `nautilus-python` (Fedora/Arch), then restart GNOME Files (`nautilus -q`). Includes full 8-item selection and 7-item folder-background submenus plus live event-driven badges. |
| **Cinnamon (`Nemo`)** *(Container-verified on Ubuntu 22.04 & 24.04)* | `~/.local/share/nemo-python/extensions/openboxsync_badges.py` (plus automatic `~/.local/share/nemo/actions/openboxsync-*.nemo_action` fallback when `nemo-python` is not installed) | Works out of the box on fresh Linux Mint with native `.nemo_action` right-click menus. Install `nemo-python` and restart Nemo (`nemo -q`) for live status badges and synced-folder-aware submenus (startup self-healing removes the fallback `.nemo_action` files automatically to prevent duplicates). |
| **MATE (`Caja`)** *(Container-verified on Ubuntu 22.04 & 24.04)* | `~/.local/share/caja-python/extensions/openboxsync_badges.py` | Install `python3-caja` (Ubuntu MATE/Debian) or `python-caja` (Fedora/Arch), then restart Caja (`caja -q`). Includes full 8-item selection and 7-item background submenus plus live event-driven badges. |
| **XFCE (`Thunar`)** *(Container-verified on Ubuntu 22.04 & 24.04)* | Reversible OpenBoxSync `<action>` entries in `~/.config/Thunar/uca.xml` + in-process `gi.repository.Gio` `metadata::emblems` helper | Clean `OpenBoxSync` submenu (`Copy Box Link`, `Open on Box Website`, `Keep on This PC (Offline)`, `Keep Online-Only (0 B Here)`, `Unsync from This PC (Keep on Box)`, `Show Unsynced Box Folders Here...`, `Refresh from Box`, `Open OpenBoxSync Folders & Cache...`) plus event-driven GIO status emblems that preserve user emblems (`emblem-favorite`) and clear cleanly on `badges uninstall`. Existing custom actions in `uca.xml` are preserved intact. |

> **Help test non-KDE file managers:** Nautilus 3 & 4, Nemo, Caja, and Thunar are verified end-to-end in Ubuntu 22.04 and 24.04 containers alongside daily KDE Plasma 6 Wayland + Dolphin usage. If you hit any distro-specific quirk, please open a [Bug Report](https://github.com/Hananel-Hazan/OpenBoxSync/issues/new?template=bug_report.md) with your `openboxsync badges status` output!
