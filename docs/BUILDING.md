# Building, Testing & Packaging from Source

[← Back to README](../README.md) · [Architecture](../ARCHITECTURE.md) · [Contributing](../CONTRIBUTING.md)

---

## 1. Prerequisites

Install the stable Rust toolchain (`rustc`, `cargo`, `clippy`, `rustfmt`) via [rustup](https://rustup.rs/):

```bash
rustup toolchain install stable
rustup component add clippy rustfmt
```

### System Build Dependencies (Ubuntu 22.04+ / Debian 12+)

```bash
sudo apt-get update && sudo apt-get install -y \
  binutils cmake fuse3 pkg-config python3 squashfs-tools curl \
  libgl1-mesa-dev libwayland-dev libxkbcommon-dev \
  libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

### Optional Extras

- **KDE Frameworks 6 Dolphin overlay plugin** (on KF6 distros such as Ubuntu 24.10+ / 26.04+ / Debian 13+ / Fedora 41+, so `./scripts/build-appimage.sh` compiles and bundles `openboxsync-dolphin-badges.so` automatically):
  ```bash
  sudo apt-get install -y extra-cmake-modules qt6-base-dev libkf6kio-dev libkf6coreaddons-dev
  ```
- **Cross-compiling `aarch64` (`arm64`) on an `x86_64` host:**
  ```bash
  sudo apt-get install -y gcc-aarch64-linux-gnu libc6-dev-arm64-cross
  rustup target add aarch64-unknown-linux-gnu
  ```

---

## 2. Build, Lint, Test & Package

```bash
# One-command full test & lint runner (rustfmt + clippy -D warnings + all unit/integration/FUSE/SQLite-plan suites)
./scripts/run-tests.sh

# Optional: install a local git pre-push hook so every push runs fast verification automatically
./scripts/run-tests.sh --install-git-hook

# Or run individual steps directly:
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build release binaries, enforce readelf -d + ldd zero-GUI/GPU/libfuse daemon link gates,
# and produce dist/OpenBoxSync-<arch>.AppImage + .sha256
./scripts/build-appimage.sh --arch x86_64

# Build standalone single-binary headless server archives (dist/openboxsync-headless-<arch>.tar.gz + .sha256)
./scripts/build-headless-tarball.sh --arch x86_64

# Optional cross-builds for ARM64
./scripts/build-appimage.sh --arch aarch64
./scripts/build-headless-tarball.sh --arch aarch64
```

> **Note on the daemon link gate:** `./scripts/build-appimage.sh` automatically runs `readelf -d` (and native `ldd`) on `target/release/openboxsync` and fails the build if Wayland, X11, OpenGL/EGL, Vulkan, GTK, Qt, `libdbus`, OpenSSL, or `libfuse` ever creep into the background daemon.

---

## 3. Optional Live Box Sandbox Burn-In (`#[ignore]`)

To run the end-to-end live Box integration suite against a disposable **non-root** Box folder (`folder_id != "0"`):

```bash
./dist/OpenBoxSync-x86_64.AppImage --home /tmp/openboxsync-live.home auth-test --login \
  --client-id "<CLIENT_ID>" --client-secret "<CLIENT_SECRET>"

OPENBOXSYNC_LIVE_HOME=/tmp/openboxsync-live.home \
OPENBOXSYNC_LIVE_TEST_FOLDER_ID="<NON_ZERO_SANDBOX_FOLDER_ID>" \
  cargo test -p openboxsync-core --test live_box_sandbox -- --ignored --nocapture
```

---

## 4. Workspace Layout

| Path | Role |
| :--- | :--- |
| `crates/openboxsync-core` | Portable/real-home path resolution & host subprocess env sanitizer, self-cleaning WAL SQLite store, startup health validator, dual auth providers (`Standard` / `GovCloud` / `Custom`), HTTP/2 Box API client, streaming `/plan` chunked delta uploader & resumable `.boxpart` downloader, zero-at-rest `HydrationCacheManager`, opt-in `badges` installer, 3-way reconciler, and two-lane priority queue. |
| `crates/openboxsync-daemon` (`openboxsync`) | Headless `tokio` daemon, pure-Rust `/dev/fuse` `OnlineOnly` virtual filesystem, recursive folder badge roll-up, subtree-scoped `inotify` watcher, Unix socket IPC server/client, `ksni` `StatusNotifierItem` tray + watcher probe, FreeDesktop notifications, and CLI subcommands. |
| `crates/openboxsync-ui` (`openboxsync-ui`) | Short-lived `eframe`/`egui` `--ui` helper (`--setup`, `--folders`, `--conflicts`, `--recovery`, Hydration Cache & File Manager Badges panel, RTL/Hebrew BiDi & Unicode font fallback, and pure-`egui` fallback directory picker). |
| `integrations/` | Strictly opt-in host file-manager plugins: `integrations/dolphin-badges/` (`KF6` `KOverlayIconPlugin` CMake subproject) and `integrations/filemanager-python/openboxsync_badges.py` (stdlib client for `Nautilus`, `Nemo`, `Caja`, `gio`, and `Thunar`). |
| `scripts/build-appimage.sh` | Multi-arch (`x86_64` / `aarch64`) Type-2 `.AppImage` builder with strict `readelf -d` + `ldd` daemon link gates, integration bundling, and `.sha256` generation. |
