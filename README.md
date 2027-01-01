<p align="center">
  <img src="assets/openboxsync.svg" alt="OpenBoxSync icon" width="128">
</p>

<h1 align="center">OpenBoxSync</h1>

<p align="center">
  <b>A free, lightweight desktop and server sync app for Box on Linux and Windows.</b><br>
  Tiny memory footprint, zero-space Online-Only cloud folders, safe backups, and clear plain-English health alerts.
</p>

<p align="center">
  <a href="https://github.com/Hananel-Hazan/OpenBoxSync/releases/latest"><img alt="Download Latest Release" src="https://docs.appimage.org/_images/download-appimage-banner.svg" height="48"></a>
</p>

<p align="center">
  <a href="https://github.com/Hananel-Hazan/OpenBoxSync/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/Hananel-Hazan/OpenBoxSync?label=release"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue"></a>
  <img alt="Linux and Windows" src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-555555">
  <img alt="Tiny background memory" src="https://img.shields.io/badge/idle%20RAM-~29%20MB-2ea44f">
  <a href="#suggestions-contributors--ai-assisted-prs"><img alt="Human-driven AI PRs welcome" src="https://img.shields.io/badge/AI--assisted%20PRs-human%20behind%20the%20wheel-ff69b4"></a>
  <a href="https://github.com/sponsors/Hananel-Hazan"><img alt="Sponsor on GitHub" src="https://img.shields.io/badge/sponsor-%E2%9D%A4-EA4AAA?logo=githubsponsors&logoColor=white"></a>
</p>

---

> **Heads up:** **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc.** ("Box" is a trademark of Box, Inc.)  
> **Provided "AS IS" without warranty of any kind** under [`AGPL-3.0-or-later`](LICENSE). See [`SECURITY.md`](SECURITY.md) for reporting security issues privately.

## What is OpenBoxSync?

Box does not make an official Linux desktop sync app, and many cloud sync apps use a lot of memory or leave you guessing when something goes wrong.

**OpenBoxSync** keeps your Box folders in sync with your computer quietly, safely, and with almost no resource usage. It runs on **Linux desktops**, **Windows 10 & 11**, and **Linux servers**.

- **Stays tiny in the background.** While idle, the background sync app uses about 10 MB of private working memory (around 29 MB total including shared system libraries).
- **Zero wasted memory when closed.** Open the settings window whenever you want to manage folders; the moment you close the window, your computer gets 100% of that window memory back.
- **Clean and portable.** Install it normally, or keep all of its settings and cache inside one portable folder next to the app so it leaves no clutter behind.
- **Direct and private.** Your sign-in stays on your own computer and talks straight to Box—there is no middleman server in between.

---

## Features OpenBoxSync Has Today

### Sync your folders your way
- ☁️ **Four sync modes, chosen folder by folder:**
  - **Active Sync:** Keeps your computer and Box updated in both directions in real time.
  - **Scheduled Sync:** Syncs both directions on a schedule (or whenever you click sync) without constantly watching every file.
  - **Online-Only (Zero Disk Space):** Browse huge Box folders right inside your normal file manager while using **0 bytes** on your hard drive. Files download automatically the moment you open them, and temporary copies clear back to zero when you are done.
  - **One-Way Backup:** Safely backs up folders from your computer to Box without ever changing, renaming, or deleting your local files.
- 📂 **Online-Only subfolders inside synced folders:** Keep your main working folders saved on your computer while turning individual heavy subfolders into zero-space Online-Only folders.
- 📌 **Pin files for offline work:** Right-click any Online-Only file or folder (or use the app) to always keep a local copy ready, even without internet.
- 🔗 **Connect an existing Box folder without re-downloading:** Moving from Box Drive or reconnecting an existing folder? OpenBoxSync checks both sides safely first, shows you any differences in plain English, and links matching files without re-uploading or re-downloading everything.

### Built right into your desktop
- 🏷️ **File manager icons & right-click menu:** Optional status badges (online-only, saved offline, syncing, or warning) and a clean right-click menu in **Windows File Explorer**, **KDE Dolphin**, **GNOME Files**, **Cinnamon Nemo**, **MATE Caja**, and **XFCE Thunar**.
- 📤 **One-click sharing links & open on web:** Right-click any synced file or folder (or click inside OpenBoxSync) to copy a Box sharing link or open it directly on the Box website.
- 🌍 **Made for everyday desktops:** Works with Personal, Business, University SSO, and GovCloud Box accounts, handles secondary external drives, supports Dark and Light themes, and renders international and right-to-left (such as Hebrew) filenames cleanly.

### Fast, safe, and gentle on your computer
- 🚚 **Big files never block small ones:** Small documents and notes use a fast lane so a giant upload never holds up your everyday work. Large edits resend only the parts that changed, and interrupted downloads pick up where they left off.
- ⏱️ **Speed limits, schedules & battery protection:** Set upload and download speed caps, create time-of-day schedules (like slower during work hours and full speed overnight), and automatically slow down or pause on metered connections or low laptop battery.
- 🛡️ **Strong safety guardrails:**
  - **Safe through sudden shutdowns and power cuts:** When your computer turns back on, OpenBoxSync checks your folders and resumes cleanly.
  - **Mass-delete protection:** Automatically pauses and asks before removing a large batch of files if an external drive is unplugged or a folder goes missing.
  - **Protects read-only shared folders & big conflicts:** Keeps your local edits safe instead of overwriting them, and asks before moving very large conflicting files.
- 🧹 **Smart ignore lists & noisy-folder advisor:** One-click presets skip noisy temporary files, caches, build outputs, and coding-tool scratch files while keeping your real work safe. A built-in advisor points out folders creating unnecessary uploads and offers one-click fixes.

### Peace of mind: email alerts, weekly reports & hard-drive health
- 📬 **Actionable email alerts:** Optional on desktops and required on unattended servers. Get notified by email if syncing stops, a login expires, or a folder needs attention.
- 📊 **Weekly backup status report:** Receive a clear weekly email summarizing how much is backed up in each folder, how it grew over the past week, and whether anything needs your attention.
- 🩺 **Automatic local hard-drive health checks:** Quietly monitors the drives holding your synced folders and warns you in plain, non-technical English via desktop notifications, inside the app, and by email if a drive starts showing wear or damage—explaining what is happening, why you are seeing it, and what to do next. It alerts you once when a problem starts, keeps you updated calmly in your weekly report, and alerts you right away again only if the drive gets worse.

### Servers, huge backups & easy maintenance
- 🖥️ **Headless & server backup mode:** A lightweight standalone server download runs on Linux servers and research clusters without a graphical desktop, with full command-line control, automatic background services, multi-user system backup mode, and optional privacy-safe metrics export for server monitoring dashboards.
- 🧩 **Verified restores, huge files & tricky filenames (optional for backups):** Restore any backed-up folder, subfolder, or single file back from Box with automatic checksum verification. For backup folders, you can also optionally split files larger than Box's single-file limit into restorable pieces and safely map filenames that Box normally rejects—then restore everything back to its exact original name and contents with one command.
- 🔄 **One-click updates with safety rollback:** Built-in update checks let you upgrade in place and automatically roll back to the previous version if anything fails to start.
- 🎒 **Easy migration & troubleshooting:** Export and import your settings to move to a new PC quickly, save a plain-text machine reconstruction checklist of your installed tools, or generate a privacy-cleaned diagnostic report in one click.

---

## What Is Coming Next (Roadmap)

Here is what is planned next on the road to `v1.0.0` (see [ROADMAP.md](ROADMAP.md) for the full technical roadmap and version history):

- 🔔 **Full In-App Alerts & Live Backup Status Panel:** Bring every email-level alert (lost sign-in, overdue backups, unreadable folders, repeated skipped files, full account, and drive health) to friendly desktop notifications, a clear system-tray attention badge, and a plain-English Alert Box inside the app when email alerts are turned off—plus an always-visible Backup Status panel showing what is safely backed up per folder right beside clickable lists of anything skipped, ignored, or waiting.
- 🤝 **Full Sharing Window:** Invite specific people by email, adjust collaborator permissions, and set link passwords or expiration dates directly from your desktop.
- 🕰️ **File Version History & Cloud Trash Recovery:** Browse and restore older versions of your files or recover deleted items from Box Trash without opening a web browser.
- 👥 **Multiple Box Accounts Side by Side:** Run a Personal account and a Work or University account together and switch between them easily.
- 📦 **Native Linux System Packages:** Standard packages for Ubuntu/Debian, Fedora/openSUSE, Arch, and Flatpak alongside the portable AppImage for effortless installs.
- 🦾 **More ARM64 Real-Hardware Testing:** Deeper everyday testing on Raspberry Pi, ARM laptops, and Apple Silicon Linux machines.
- 🔒 **Optional Client-Side Encryption:** An opt-in privacy mode that encrypts selected folders on your own computer before uploading them to Box.

---

## Good to Know Before You Start

A few honest notes so there are no surprises:

- 🔑 **First-time login takes about 2 minutes:** Because OpenBoxSync has no central server holding shared keys, you create your own free Box app once in the Box Developer Console (Box requires two-factor login on Personal accounts). A step-by-step walkthrough is in [Box Auth Setup](docs/BOX-AUTH.md).
- 📝 **Box Notes and Box web links stay in your browser:** They are web-only Box items, so OpenBoxSync leaves them alone.
- 🐧 **A couple of Linux desktop quirks:** Some newer Linux systems ask for one small helper package (`libfuse2`) to open AppImage files, and standard GNOME hides tray icons unless you turn on OpenBoxSync's Application Menu launcher or the GNOME AppIndicator extension. Full instructions are in [Installation & Compatibility](docs/INSTALLATION.md).
- 🧪 **Where testing is deepest:** KDE Dolphin and Windows File Explorer are tested every day. GNOME Files, Cinnamon Nemo, MATE Caja, XFCE Thunar, and ARM64 Linux builds are all included and tested automatically, and real-world user feedback on them is always welcome.

---

## Quick Start

Download the build for your system from [GitHub Releases](https://github.com/Hananel-Hazan/OpenBoxSync/releases/latest):

### Linux Desktop (AppImage)

Make the downloaded file runnable and start it:

```bash
chmod 0755 OpenBoxSync-x86_64.AppImage
./OpenBoxSync-x86_64.AppImage
```

*(Want portable mode so everything stays in one folder? Create an empty folder named `OpenBoxSync-x86_64.AppImage.home` right next to the AppImage before launching it.)*

### Windows 10 & 11

1. Download `OpenBoxSync-windows-x86_64.zip` and extract it to any folder you like.
2. Double-click `openboxsync.exe` (or run it from Start). No admin password or extra drivers are required.

### First Launch

On first launch, the **Setup Wizard** opens automatically to walk you through signing in to Box and choosing your folders. When you close the window, OpenBoxSync keeps syncing quietly from your system tray.

Running on a **Linux server without a screen**? Grab `openboxsync-headless-x86_64.tar.gz` (or `aarch64`) and see [Headless Linux & Server Backup](docs/HEADLESS-LINUX.md).

---

## Documentation & Technical Guides

Prefer deeper technical details, architecture notes, or a full version-by-version change log? Everything technical lives in these guides:

| Guide | What's inside |
| :--- | :--- |
| [Installation & Compatibility](docs/INSTALLATION.md) | Standard vs. portable install, download checksum verification, Linux helper notes, Windows setup, and upgrade steps |
| [Box Auth Setup](docs/BOX-AUTH.md) | Step-by-step Box login guide (Personal, University/Enterprise SSO, GovCloud, unattended server auth, and fallback login) |
| [Online-Only & File Manager Badges](docs/ONLINE-ONLY-AND-BADGES.md) | Zero-space cloud folders, cache size and idle cleanup settings, offline pinning, and file-manager badges & menus |
| [Headless Linux & Server Backup](docs/HEADLESS-LINUX.md) | Standalone server binaries, SSH sign-in, background services, email alerts, weekly reports, and multi-user server backups |
| [Command Line, Settings & Ignored Files](docs/CLI-AND-CONFIG.md) | Complete CLI commands, desktop flags, built-in ignore presets, and `.boxignore` rules |
| [Roadmap](ROADMAP.md) | Detailed technical milestones (released through `v0.8.2`) and planned work ahead |
| [Technical Changelog](CHANGELOG.md) | Detailed version-by-version technical release log and upgrade notes |
| [Architecture](ARCHITECTURE.md) | Technical design, process separation, memory/database limits, virtual filesystem internals, and safety rules |
| [Platform Assumptions](docs/ASSUMPTIONS.md) | Verified Box API, Linux, Windows, and database assumptions and automated checks |
| [Building from Source](docs/BUILDING.md) | Compiling OpenBoxSync yourself, running test suites, and building packages |
| [Contributing](CONTRIBUTING.md) & [Security](SECURITY.md) | How to contribute, AI-assisted PR guidelines, and private security reporting |

---

## Suggestions, Contributors & AI-Assisted PRs

Suggestions, bug reports, desktop feedback, and pull requests are always welcome.

**AI-assisted contributions are welcome, with one firm rule: a human must be behind the wheel.** Use any tool you like, as long as *you* read, understand, test, and stand behind every line you submit (and note in your PR that an AI helped).

**Where feedback helps most right now:**

- 🦾 **ARM64 Linux hardware:** Trying OpenBoxSync on a Raspberry Pi, Asahi Linux Mac, or ARM laptop and sharing how it goes.
- 📂 **Non-KDE Linux file managers:** Everyday feedback for GNOME Files, Cinnamon Nemo, MATE Caja, and XFCE Thunar.
- 🪟 **Windows 10 & 11 setups:** Real-world feedback on Online-Only folders, Explorer badges, and Office/creative apps.
- 🗺️ **Upcoming roadmap features:** Anything listed under [What Is Coming Next](#what-is-coming-next-roadmap) or in [ROADMAP.md](ROADMAP.md).

Before opening a pull request, please read [ARCHITECTURE.md](ARCHITECTURE.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Support the Project

OpenBoxSync is free and open source, and will stay that way. If it saves you time every day and you would like to say thanks, you can [sponsor it on GitHub](https://github.com/sponsors/Hananel-Hazan). A helpful bug report, test report, or pull request is worth just as much.

---

## License & Disclaimer

- **License:** GNU Affero General Public License v3.0 or later ([`AGPL-3.0-or-later`](LICENSE)).
- **Bundled font:** `openboxsync-ui` embeds `NotoSansHebrew-Regular.ttf` (Copyright 2010–2020 Google LLC) under the SIL Open Font License 1.1 ([`assets/fonts/OFL-1.1.txt`](assets/fonts/OFL-1.1.txt)).
- **Disclaimer:** **Unofficial — not affiliated with, endorsed by, or sponsored by Box, Inc. Provided "AS IS" without warranty of any kind.**
