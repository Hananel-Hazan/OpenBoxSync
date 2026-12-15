# Installation, Deployment Modes & Compatibility

[← Back to README](../README.md) · [Box Auth Setup](BOX-AUTH.md) · [Online-Only & Badges](ONLINE-ONLY-AND-BADGES.md) · [CLI & Config](CLI-AND-CONFIG.md)

OpenBoxSync ships as self-contained Type-2 `.AppImage` and standalone headless `.tar.gz` binaries for Linux (`x86_64` / `aarch64`, Ubuntu 22.04 LTS / `glibc >= 2.35` baseline), plus a portable/standard `.zip` bundle (`OpenBoxSync-windows-x86_64.zip`) for Windows 10 (1709+) and Windows 11.

---

## 1. Download & Verify

Download `OpenBoxSync-x86_64.AppImage` (or `OpenBoxSync-aarch64.AppImage`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Hananel-Hazan/OpenBoxSync/releases), verify the checksum, and make it executable:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
chmod 0755 OpenBoxSync-x86_64.AppImage
```

---

## 2. Portable vs. Standard Mode

OpenBoxSync supports two state-storage modes out of the box—no installer required for either:

| Feature | Mode A: Portable `.AppImage.home/` | Mode B: Standard Linux XDG |
| :--- | :--- | :--- |
| **How to activate** | Create `<AppImageName>.home/` next to the `.AppImage` | Run the `.AppImage` directly (no `.home` folder) |
| **Config, auth, DB, cache & logs** | `<AppImageName>.home/` (`0700`) | `~/.local/share/openboxsync/` (`0700`) |
| **Host `~/.local/share` footprint** | **Zero** (100% self-contained beside the binary) | Standard XDG user data directory |
| **Default sync folder (`~/Box`)** | Real `/home/<user>/Box` (via `/etc/passwd`) | Real `/home/<user>/Box` (via `/etc/passwd`) |
| **Browser / file dialog `$HOME`** | Restored to your real `/home/<user>` | Native `/home/<user>` |

### Mode A: Portable `.AppImage.home/` (Zero Host Footprint)

```bash
mkdir -p ~/Applications/OpenBoxSync
mv OpenBoxSync-x86_64.AppImage ~/Applications/OpenBoxSync/
mkdir -m 0700 -p ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage.home

~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage
```

Keep the filename stable (`OpenBoxSync-x86_64.AppImage`) when upgrading, because the AppImage runtime matches `<exact-filename>.home`. To upgrade cleanly, stop the running daemon first (`./OpenBoxSync-x86_64.AppImage quit`) and replace the `.AppImage` file.

> **Why your browser won't open an empty profile:** In portable mode, the AppImage runtime points `$HOME` at `.AppImage.home/`. OpenBoxSync resolves your real home directory from `/etc/passwd` (`getpwuid_r`) before suggesting `~/Box` or launching external host tools (`xdg-open`, `kdialog`, `zenity`), so your browser never dumps a fresh cache inside `.AppImage.home/`.

### Mode B: Standard Linux XDG (`~/.local/share/openboxsync`)

```bash
mkdir -p ~/.local/bin
mv OpenBoxSync-x86_64.AppImage ~/.local/bin/openboxsync
~/.local/bin/openboxsync
```

*(You can also point to any custom state directory via `--home <DIR>` or `OPENBOXSYNC_HOME=<DIR>`.)*

---

## 3. Linux Distro & Desktop Notes

### AppImage `libfuse2` Requirement (or Zero-FUSE Extraction)

Type-2 `.AppImage` runtimes dynamically load `libfuse.so.2`, while newer Linux distros ship `fuse3` by default. If launching the `.AppImage` prints `dlopen(): error loading libfuse.so.2`, install the `fuse2` library for your distro:

- **Ubuntu 24.04+ / Debian 13+:** `sudo apt install libfuse2t64`
- **Ubuntu 22.04 / Debian 12 / Linux Mint 21:** `sudo apt install libfuse2`
- **Fedora / RHEL 9+:** `sudo dnf install fuse-libs`
- **Arch Linux:** `sudo pacman -S fuse2`

**Don't want `libfuse2`?** Run without it via extraction:

```bash
APPIMAGE_EXTRACT_AND_RUN=1 ./OpenBoxSync-x86_64.AppImage
```

Or unpack once and run directly:

```bash
./OpenBoxSync-x86_64.AppImage --appimage-extract
./squashfs-root/AppRun
```

*(Note: `Online-Only` virtual mounts separately use Linux's `/dev/fuse` + `fusermount3`, which comes from `fuse3`—already installed on most modern desktops.)*

### GNOME Shell & Trayless Desktops

Vanilla GNOME Shell hides `StatusNotifierItem` system tray icons unless the [AppIndicator and KStatusNotifierItem Support](https://extensions.gnome.org/extension/615/appindicator-support/) extension (`sudo apt install gnome-shell-extension-appindicator`) is enabled.

OpenBoxSync automatically checks whether a tray watcher (`StatusNotifierWatcher`) is running on D-Bus during `health-check` and Step 1 of the Setup Wizard. On trayless desktops:

- Turn on **Show in Application Menu** in the UI to create a self-healing `~/.local/share/applications/openboxsync.desktop` launcher with quick actions (*Open Folders*, *Setup Wizard*, *Resolve Conflicts*, *Safety Recovery*, *Quit Daemon*), **or**
- Drive the daemon from the terminal (see [CLI & Config](CLI-AND-CONFIG.md)).

### System Tray Auto-Tuck (KDE Plasma & Friends)

During normal operation (`Idle`, `Syncing`, `Paused`), OpenBoxSync reports `Passive` status so the tray icon tucks politely into the *Status and Notifications* overflow popup without flickering your panel on background polls. It pops out automatically for first-run setup or errors/conflicts, and you can right-click the tray icon and check **Pin Icon to Panel** if you prefer it visible full-time.

### Native Folder Pickers

OpenBoxSync uses `kdialog` on KDE and `zenity` on GTK/GNOME desktops (with sanitized real `HOME`), and falls back automatically to a built-in pure-`egui` directory picker on tiling window managers or minimal setups where neither is installed.

---

## 3B. Windows 10 (1709+) & Windows 11 Installation

Download `OpenBoxSync-windows-x86_64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Hananel-Hazan/OpenBoxSync/releases), verify the checksum in PowerShell, and extract the folder:

```powershell
Get-FileHash .\OpenBoxSync-windows-x86_64.zip -Algorithm SHA256
# Compare with the OpenBoxSync-windows-x86_64.zip line in SHA256SUMS.txt
Expand-Archive .\OpenBoxSync-windows-x86_64.zip -DestinationPath "$env:USERPROFILE\Apps"
```

### Standard vs. Portable Mode on Windows

- **Standard Mode:** Run `openboxsync.exe` directly. State, DPAPI-protected auth tokens, SQLite DB, hydration cache, and logs are stored in `%LOCALAPPDATA%\OpenBoxSync\` with current-user-only NTFS ACLs.
- **Portable Mode (Zero AppData Footprint):** Create an empty folder named `openboxsync.exe.home` next to `openboxsync.exe` before launching. All state stays strictly inside `openboxsync.exe.home\`.

### Windows SmartScreen & Code-Signing Notice

OpenBoxSync is an independent open-source project currently distributed as an unsigned binary. On first run, Windows SmartScreen may display *"Windows protected your PC"*. Always verify the `SHA-256` checksum against the official `SHA256SUMS.txt` first, then select **More info → Run anyway** (or run `Unblock-File .\openboxsync.exe, .\openboxsync-ui.exe` in PowerShell).

### Native Cloud Files (`CfApi`) Online-Only & Explorer Menu

- `OnlineOnly` sync roots and subfolder carve-outs use Windows' built-in Cloud Files API (`cldapi.dll` / `cldflt.sys` on NTFS) with native File Explorer cloud status badges—zero third-party kernel drivers or administrator elevation required.
- Enable the optional per-user 6-item File Explorer cascading right-click menu (`HKCU\Software\Classes`, zero admin privileges):
  ```powershell
  .\openboxsync.exe badges install
  ```
- A portable Winget manifest template is also provided at [`packaging/winget/HananelHazan.OpenBoxSync.yaml`](../packaging/winget/HananelHazan.OpenBoxSync.yaml).

### Clean Windows Uninstallation (Zero Leftovers)

```powershell
.\openboxsync.exe quit
.\openboxsync.exe badges uninstall --unregister-cloud-roots
```

Then disable **Launch at Login** in Settings (or remove `OpenBoxSync` from `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) and delete the extracted folder (plus `%LOCALAPPDATA%\OpenBoxSync\` if using Standard Mode). Your synced Box folders and files are never deleted.

---

## 4. Compatibility Matrix

| Category | Supported Environments & Behavior |
| :--- | :--- |
| **Operating Systems & Packaging** | Linux (`x86_64` & `aarch64` `.AppImage` + standalone headless `.tar.gz`), **Windows 10 (1709+) & Windows 11 (`x86_64` portable/standard `.zip` + Winget template)** |
| **Online-Only Virtual Mounts** | Linux pure-Rust `/dev/fuse` + `fusermount3` (zero `libfuse` C links); **Windows native Cloud Files API (`CfApi` / `cldapi.dll`) on NTFS** (zero third-party drivers or admin install) |
| **Linux Baseline** | `glibc >= 2.35` (built on **Ubuntu 22.04 LTS**): Ubuntu 22.04 / 24.04 / 26.04+, Debian 12+, Linux Mint 21+, Pop!\_OS 22.04+, Fedora 36+, RHEL / AlmaLinux / Rocky 9+, openSUSE Leap 15.6+ / Tumbleweed, Arch Linux |
| **Display Servers** | Wayland and X11 (`--ui` helper on Linux), native Win32/OpenGL on Windows; the background daemon requires no display server |
| **Desktop Environments** | KDE Plasma 5/6, XFCE, Cinnamon, MATE, Budgie, COSMIC (native `StatusNotifierItem` tray); vanilla GNOME Shell (via *AppIndicator* extension **or** opt-in Application Menu shortcut); Sway / Hyprland / i3 (built-in pure-`egui` fallback folder picker); Windows 10/11 system tray (`Shell_NotifyIconW`) & Toast notifications |
| **File Manager Badges (Opt-In)** | **Windows File Explorer** (native `CfApi` cloud status badges + opt-in per-user HKCU 6-item right-click menu); **KDE Plasma 6 Dolphin** (`KF6` `KOverlayIconPlugin` + KDE Service Menu — primary daily-tested Linux setup); **GNOME Files (`Nautilus`)**, **Cinnamon (`Nemo`)**, **MATE (`Caja`)**, and **XFCE (`Thunar`)** (community-supported via stdlib Python extension + `gio` emblems + reversible `uca.xml` actions) |
| **Box Account Tiers** | Personal Free (fail-fast `413` 250 MB file cap & `507` quota warnings; 2FA required for Developer Console), Personal Pro, Business / Enterprise, University / Institutional SSO (Shibboleth / Okta / Azure AD), and **Box GovCloud** (`*.box-gov.com`) |
| **Shared Folder Roles** | Editor / Co-owner (full two-way sync) and Viewer / Uploader (`403` read-only protection preserves your local edits as `(read-only local copy ...)` instead of destroying them) |
| **Local Sync Filesystems** | `ext4`, `btrfs`, `xfs`, `zfs` (full POSIX `(dev, ino)` instant move detection); `exFAT`, `NTFS` (`ntfs3` / `fuseblk`), `vfat`, `CIFS`/`SMB`, `FUSE` (`chmod`-tolerant + `(size, sha1)` move fallback) |

---

## 5. Upgrading from Legacy `BoxSync` (`v0.1.x`)

`OpenBoxSync` (`v0.2.0+`) is backward-compatible with legacy `BoxSync` state directories and `.boxsync-root` folder markers—no re-download or re-upload needed:

1. Stop the running legacy daemon cleanly:
   ```bash
   ~/Applications/BoxSync/BoxSync-x86_64.AppImage quit
   ```
2. Place `OpenBoxSync-x86_64.AppImage` in `~/Applications/OpenBoxSync/` and move or copy `BoxSync-x86_64.AppImage.home` to `~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage.home` (`chmod 0700`).
3. Remove any legacy `~/.config/autostart/boxsync.desktop` file if autostart was enabled (`OpenBoxSync` self-heals `~/.config/autostart/openboxsync.desktop` automatically on startup).
4. Verify your state and start OpenBoxSync:
   ```bash
   ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage health-check
   ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage
   ```
