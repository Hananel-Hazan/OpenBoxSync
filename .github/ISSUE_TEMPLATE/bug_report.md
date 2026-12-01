---
name: Bug Report
about: Report a bug, sync regression, or desktop compatibility issue in OpenBoxSync
title: "[Bug] "
labels: ["bug"]
assignees: ""
---

> **Security & Privacy Reminder:** Never paste contents of `oauth_client.json`, `oauth2_tokens.json`, or unredacted Bearer tokens into public issues. For security vulnerabilities, see [`SECURITY.md`](https://github.com/Hananel-Hazan/OpenBoxSync/blob/main/SECURITY.md).

## Describe the Bug

<!-- Clear and concise description of what went wrong. -->

## Steps to Reproduce

1. 
2. 
3. 

## Expected Behavior

<!-- What you expected to happen. -->

## Actual Behavior

<!-- What actually happened, including any error banners, CLI output, or `activity_log` messages. -->

## Environment

- **OpenBoxSync Version / Commit:** (e.g., `openboxsync --version` / `v0.4.0`)
- **CPU Architecture:** (e.g., `x86_64` / `aarch64` — include device model if ARM64, e.g., Raspberry Pi 5, Asahi Linux)
- **Packaging Mode:** Portable `.AppImage` + `.AppImage.home/` / Standard `.AppImage` (`~/.local/share/openboxsync`) / Built from source
- **Linux Distribution & Kernel:** (e.g., Ubuntu 24.04 / 26.04 LTS, Fedora 41, Arch Linux)
- **Desktop Environment & Session:** (e.g., KDE Plasma 6 Wayland, GNOME Wayland, Cinnamon, MATE, XFCE, Sway)
- **Sync Mode(s) Affected:** (`ActiveTwoWay` / `LowFreqClone` / `OnlineOnly` `/dev/fuse`)
- **File Manager & Badge Integration:** (e.g., Not enabled / KDE Dolphin `KF6` / GNOME Files `Nautilus` / `Nemo` / `Caja` / `Thunar` — include `python3-nautilus`/`nemo`/`caja` package version if reporting a non-KDE badge or context-menu issue)
- **Filesystem of Sync / Cache Folder:** (e.g., `ext4`, `btrfs`, `xfs`, `exFAT`, `NTFS`, `fuse.openboxsync`)
- **Box Account Type:** (e.g., Personal Free, Personal Pro, Enterprise / University SSO, GovCloud)

## Diagnostics (`health-check` / `cache status` / `badges status` / Redacted Logs)

```text
Paste output of `openboxsync health-check` (and `openboxsync cache status` / `openboxsync badges status` if relevant) or redacted lines from `<state_root>/logs/openboxsync.log` here.
```
