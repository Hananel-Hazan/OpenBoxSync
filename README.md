<p align="center">
  <img src="assets/openboxsync.svg" alt="OpenBoxSync icon" width="128">
</p>

<h1 align="center">OpenBoxSync</h1>

<p align="center">
  <b>An unofficial, lightweight, portable Rust sync client for Box on Linux.</b><br>
  Tiny background daemon (~13 MB RAM), zero-at-rest Online-Only files, and strong guardrails so your files stay yours.
</p>

<p align="center">
  <a href="https://github.com/Hananel-Hazan/OpenBoxSync/releases/latest"><img alt="Download the AppImage" src="https://docs.appimage.org/_images/download-appimage-banner.svg" height="48"></a>
</p>

<p align="center">
  <a href="https://github.com/Hananel-Hazan/OpenBoxSync/actions/workflows/ci.yml"><img alt="Linux CI Gate" src="https://github.com/Hananel-Hazan/OpenBoxSync/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue"></a>
  <img alt="Linux x86_64 and aarch64" src="https://img.shields.io/badge/Linux-x86__64%20%7C%20aarch64-555555?logo=linux&logoColor=white">
  <img alt="Daemon idle RAM ~13 MB" src="https://img.shields.io/badge/daemon%20RAM-~13%20MB-2ea44f">
  <a href="#suggestions-contributors--ai-assisted-prs"><img alt="Human-driven AI PRs welcome" src="https://img.shields.io/badge/AI--assisted%20PRs-human%20behind%20the%20wheel-ff69b4"></a>
  <a href="https://github.com/sponsors/Hananel-Hazan"><img alt="Sponsor on GitHub" src="https://img.shields.io/badge/sponsor-%E2%9D%A4-EA4AAA?logo=githubsponsors&logoColor=white"></a>
</p>

---

> **Heads up:** **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** ("Box" is a trademark of Box, Inc.)  
> **Provided "AS IS" without warranty of any kind** under [`AGPL-3.0-or-later`](LICENSE). See [`SECURITY.md`](SECURITY.md) for reporting vulnerabilities privately.

## What is it?

Box still does not ship an official Linux desktop sync client. That usually leaves Linux users living in browser tabs, fighting WebDAV timeouts, or giving half a gigabyte of RAM to a web wrapper just to keep a few folders in sync.

**OpenBoxSync** is a native Rust Box client built for modern Linux desktops (Wayland and X11, `x86_64` and `aarch64`) that actually respects your machine:

- **The always-on daemon stays tiny (~13–16 MB idle RAM).** It does not even link Wayland, X11, OpenGL, Qt, GTK, or `libfuse` (CI fails the build if GUI code sneaks into it).
- **The GUI exits when you close it.** Open the Setup Wizard or Folder Manager whenever you need it; close the window and Linux reclaims 100% of the GUI and GPU memory immediately.
- **Zero mystery footprint.** Run it as a standard Linux app or drop a `.home` folder beside the `.AppImage` to keep 100% of its config, tokens, database, cache, and logs in one portable folder.

## What it can do

- ☁️ **Four sync modes, per folder—and per subfolder.** Pick **Active** (real-time two-way sync), **Clone** (two-way sync without burning `inotify` watches—scans disk on your schedule or on demand), **Online-Only** (browse huge cloud folders at **0 bytes** on disk, stream only the chunks you open, and automatically sweep clean cache back to `0 B` when idle), or **One-Way Backup** (`backup-upload-only`, strictly read-only local -> Box archive that never modifies, downloads, renames, or deletes local files). You can even carve out individual heavy subfolders inside a synced `~/Box` folder as `0 B` **Online-Only** mounts while keeping sibling folders natively offline on disk.
- 🖥️ **First-class Headless, SSH, Server & HPC support.** Download the standalone `openboxsync-headless-<arch>.tar.gz` single binary (zero `libfuse2`, zero GUI/D-Bus libraries), sign in over SSH via copy-paste OAuth 2.0 or unattended Box Enterprise Server Auth (Client Credentials Grant & JWT `boxAppSettings` JSON), manage every workflow from the CLI (`setup`, `ls`, `roots`, `conflicts`, `recovery`, `bandwidth`), install a self-healing `systemd --user` service, or run a hardened non-root `--system` multi-user backup service (`CAP_DAC_READ_SEARCH`).
- 🔗 **In-place folder adoption (`0 B` zero-transfer linking).** Migrating from Windows Box Sync / Box Drive or reconnecting an existing `~/Box` folder? Run a strictly read-only pre-flight dry-run scan that pairs identical, case-renamed, and moved files via size-gated SHA-1 without re-uploading or re-downloading, highlights differences with one-click policy presets (*Smart Recommended*, *Cloud Authoritative*, *Local Authoritative*, *Safe Keep-Both*), ignores Windows/Office clutter (`desktop.ini`, `Thumbs.db`, `~$*.docx`), and detects `cp -r` bulk timestamp resets automatically.
- 📌 **Pin what you need offline.** Keep individual files or subfolders inside an Online-Only folder permanently offline—via the GUI, CLI, extended attributes, or your file manager's right-click menu.
- 🎒 **Portable or standard, no clutter.** Supports both self-contained `.AppImage.home/` mode and standard `~/.local/share/openboxsync`. Either way, synced files default to your real `~/Box` and launching your browser for login never opens an empty profile inside `.AppImage.home/`.
- 🚚 **Two-lane transfers up to 8 GB.** Small files take a fast lane so an 8 GB dataset never blocks a 2 KB note. Big edits reuse unchanged chunks on Box instead of re-uploading the whole file, and interrupted downloads resume cleanly.
- 🛡️ **Paranoid about data safety (in a good way).** Checks your machine ID, mount points, and folder markers before syncing so an unplugged USB drive never looks like *"please delete my entire cloud."* Auto-pauses if `> 50` local files disappear at once, protects your edits inside read-only shared folders instead of overwriting them, and pauses `>= 500 MB` conflicts to ask before moving gigabytes.
- 🏷️ **Opt-in file manager badges & context menus.** Recursive folder status badges (`☁️ Online-Only`, `✅ Offline`, `⛅ Partial`, `🔄 Syncing`, `⚠️ Error`) work built-in inside `--ui --folders`, with optional, cleanly removable integrations for **KDE Plasma 6 Dolphin** (daily-tested) plus **Nautilus, Nemo, Caja, and Thunar**.
- 🔐 **Personal, Business/Enterprise, University SSO & GovCloud.** Zero maintainer-operated auth servers in the middle—your credentials and rotating tokens stay strictly `0600` on your own machine.
- 🌍 **Built for real Linux setups.** Handles `ext4`/`btrfs`/`xfs`/`zfs` and secondary `exFAT`/`NTFS` drives, catches Linux case-only filename collisions before Box rejects them, and includes Hebrew/RTL BiDi and Unicode font support in the UI.

## What it can't do (yet)

Stated plainly so you don't hit any of these the hard way:

- 🔑 **First-time login takes a 2-minute trip to the Box Developer Console.** Because OpenBoxSync has no central server holding shared OAuth secrets, you create your own Box OAuth 2.0 app once (and Box requires 2FA on Personal accounts before opening the Developer Console). If your IT department locks that down, the official `@box/cli` bridge works as a fallback. Full walkthrough in [Box Auth Setup](docs/BOX-AUTH.md).
- 🧩 **AppImages need `libfuse2` on newer distros.** Ubuntu 24.04+, Debian 13+, Fedora, and Arch ship `fuse3` by default, so launching an AppImage may ask for `libfuse2`—one package install, or run with `APPIMAGE_EXTRACT_AND_RUN=1`. *(Separately, `Online-Only` mode uses `fuse3`, which most desktops already have.)*
- 👻 **Vanilla GNOME hides tray icons.** Install the *AppIndicator* GNOME extension, or turn on OpenBoxSync's built-in **Show in Application Menu** launcher instead.
- 🐬 **Dolphin (KDE Plasma 6) is the daily-tested file manager.** Badges and right-click menus for GNOME Files (`Nautilus`), Cinnamon (`Nemo`), MATE (`Caja`), and XFCE (`Thunar`) are built and CI-tested, but they need more everyday users poking at them.
- 🦾 **ARM64 (`aarch64`) builds haven't had enough real-hardware miles yet.** Every release is cross-compiled and smoke-tested under QEMU in CI, which catches a lot—just not everything a real Raspberry Pi, Asahi Mac, or ARM laptop will.
- 📝 **Box Notes (`.boxnote`) and web links stay in the browser.** They are Box cloud-only virtual items, so OpenBoxSync leaves them untouched.

## Quick Start

Download `OpenBoxSync-x86_64.AppImage` (or `OpenBoxSync-aarch64.AppImage`) from [GitHub Releases](https://github.com/Hananel-Hazan/OpenBoxSync/releases/latest) and make it executable:

```bash
chmod 0755 OpenBoxSync-x86_64.AppImage
```

**Standard install** (stores state in `~/.local/share/openboxsync`):

```bash
mkdir -p ~/.local/bin
mv OpenBoxSync-x86_64.AppImage ~/.local/bin/openboxsync
~/.local/bin/openboxsync
```

**Portable install** (zero host footprint—everything stays inside `.AppImage.home/`):

```bash
mkdir -p ~/Applications/OpenBoxSync
mv OpenBoxSync-x86_64.AppImage ~/Applications/OpenBoxSync/
mkdir -m 0700 -p ~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage.home
~/Applications/OpenBoxSync/OpenBoxSync-x86_64.AppImage
```

On first launch, the **Setup Wizard** opens automatically to walk you through signing in to Box and picking which folders to sync. When you close the window, the daemon keeps quietly syncing in the background (tucked cleanly into your system tray).

Need checksum verification, distro `libfuse2` commands, GNOME tray notes, or upgrading from legacy `BoxSync` (`v0.1.x`)? See [Installation & Compatibility](docs/INSTALLATION.md).

## Documentation

Everything detailed lives in `docs/` and the project guides so this page stays readable:

| Guide | What's inside |
| :--- | :--- |
| [Installation & Compatibility](docs/INSTALLATION.md) | Portable vs. Standard modes, SHA-256 verification, `libfuse2` / GNOME notes, full Compatibility Matrix, upgrading from legacy `BoxSync` |
| [Headless Linux, SSH, HPC & Backup](docs/HEADLESS-LINUX.md) | Standalone `.tar.gz` server binaries, SSH copy-paste & CCG/JWT Server Auth, full CLI lifecycle, `systemd --user`, monitoring exit codes, bandwidth throttling, and multi-user `--system` backup mode |
| [Box Auth Setup](docs/BOX-AUTH.md) | Step-by-step Box Developer Console OAuth 2.0 setup (Personal + 2FA, University/Enterprise SSO, GovCloud), unattended CCG/JWT Server Auth, and `@box/cli` fallback |
| [Online-Only & File Manager Badges](docs/ONLINE-ONLY-AND-BADGES.md) | `0 B` Online-Only virtual mounts, hydration cache tuning & relocation, pinning offline, thumbnailer guard, and opt-in badges (`Dolphin`, `Nautilus`, `Nemo`, `Caja`, `Thunar`) |
| [CLI, UI & `.boxignore`](docs/CLI-AND-CONFIG.md) | All CLI & `--ui` commands, daemon flags, built-in ignore list, and `.boxignore` syntax |
| [Building from Source](docs/BUILDING.md) | Build dependencies, tests, Clippy, multi-arch `.AppImage` packaging, workspace layout, and optional live Box sandbox tests |
| [Architecture](ARCHITECTURE.md) | Process topology, zero-bloat daemon link gate, SQLite anti-bloat design, `/dev/fuse` internals, and safety invariants |
| [Platform Assumptions Registry](docs/ASSUMPTIONS.md) | Empirical Box API, Linux `/dev/fuse`/desktop, SQLite WAL, and Windows platform assumptions with runtime guards & re-verification cadences |
| [Release Notes](CHANGELOG.md) | Version-by-version highlights, performance improvements, and upgrade notes (`v0.2.0` → `v0.5.22`) |
| [Roadmap](ROADMAP.md) | Released milestones (`v0.2.0` → `v0.5.22`) and what's planned next |
| [Contributing](CONTRIBUTING.md) & [Security](SECURITY.md) | Development workflow, PR gates, AI-assisted PR policy, and private vulnerability reporting |

## Suggestions, Contributors & AI-Assisted PRs

Suggestions, bug reports, desktop feedback, and pull requests are all very welcome—OpenBoxSync exists because Linux Box users needed something solid, and real-world feedback is what makes it sharp.

**LLM / AI-assisted improvements of any kind are welcome, with one firm rule: there must be a human behind the wheel.** Use whatever model or coding assistant you like, as long as *you* read, understand, test, and stand behind every line in your PR (and mention in the PR that an AI helped). Drive-by, unreviewed AI diffs waste everyone's time; thoughtful human-steered ones are awesome.

**Where help is most useful right now:**

- 🦾 **Real-hardware ARM64 (`aarch64`) testing:** Try `OpenBoxSync-aarch64.AppImage` on a Raspberry Pi, Asahi Linux Mac, or ARM laptop/SBC and let us know what works—or what breaks.
- 📂 **Non-KDE file manager badges & menus:** Daily-driver testing and distro-specific polish for GNOME Files (`Nautilus`), Cinnamon (`Nemo`), MATE (`Caja`), and XFCE (`Thunar`).
- 🐧 **Distro, filesystem & SSO edge cases:** Unusual Wayland compositors, secondary `exFAT`/`NTFS`/network drives, HPC cluster transfer nodes, or locked-down institutional Box setups (`openboxsync health-check` output helps a ton).
- 🗺️ **Upcoming roadmap features:** Cross-platform Windows Cloud Files API (`CfApi`) support and items tracked in [ROADMAP.md](ROADMAP.md).

Before opening a PR (human or human-driving-an-AI), please read [ARCHITECTURE.md](ARCHITECTURE.md) and [CONTRIBUTING.md](CONTRIBUTING.md)—especially the zero-bloat daemon link gate and deletion safety invariants.

## Support the project

OpenBoxSync is free and open source, and will stay that way. If it saves you from living in browser tabs every day and you'd like to say thanks, you can [sponsor it on GitHub](https://github.com/sponsors/Hananel-Hazan). A clear bug report, a pull request, or an ARM64 / desktop test report is worth just as much.

## License & Disclaimer

- **License:** GNU Affero General Public License v3.0 or later ([`AGPL-3.0-or-later`](LICENSE)).
- **Bundled font:** `openboxsync-ui` embeds `NotoSansHebrew-Regular.ttf` (Copyright 2010–2020 Google LLC) under the SIL Open Font License 1.1 ([`assets/fonts/OFL-1.1.txt`](assets/fonts/OFL-1.1.txt)).
- **Disclaimer:** **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc. Provided "AS IS" without warranty of any kind.**
