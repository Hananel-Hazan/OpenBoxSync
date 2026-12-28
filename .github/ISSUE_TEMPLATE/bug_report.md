---
name: Bug Report
about: Report a bug, sync regression, or desktop/server compatibility issue in OpenBoxSync
title: "[Bug] "
labels: ["bug"]
assignees: ""
---

> **Security & Privacy Reminder:** Never paste contents of `oauth_client.json`, `oauth2_tokens.json`, `alert_email.json`, or unredacted Bearer tokens into public issues. For security vulnerabilities, see [`SECURITY.md`](https://github.com/Hananel-Hazan/OpenBoxSync/blob/main/SECURITY.md).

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

- **OpenBoxSync Version / Commit:** (e.g., `openboxsync --version` / `v0.8.0`)
- **Platform & Architecture:** (e.g., Linux `x86_64` / `aarch64`, Windows 10/11 `x86_64`)
- **Packaging Mode:** Linux `.AppImage` (Portable `.home` / Standard) / Standalone Headless Server `.tar.gz` / Windows `.zip` / Built from source
- **OS & Desktop Environment:** (e.g., Ubuntu 24.04 KDE Plasma 6 Wayland, Fedora 41 GNOME, Windows 11, Headless Server)
- **Sync Mode(s) Affected:** (`ActiveTwoWay` / `LowFreqClone` / `OnlineOnly` / `BackupUploadOnly`)
- **File Manager & Badge Integration:** (e.g., Not enabled / Windows File Explorer / KDE Dolphin `KF6` / GNOME Files `Nautilus` / `Nemo` / `Caja` / `Thunar`)
- **Filesystem of Sync / Cache Folder:** (e.g., `ext4`, `btrfs`, `xfs`, `exFAT`, `NTFS`, `fuse.openboxsync`)
- **Box Account Type:** (e.g., Personal Free, Personal Pro, Enterprise / University SSO, GovCloud)

## Diagnostics (`health-check` / `diagnostics export` / Redacted Logs)

```text
Paste output of `openboxsync health-check` (or relevant redacted lines from `openboxsync diagnostics export` / `<state_root>/logs/openboxsync.log`) here.
```
