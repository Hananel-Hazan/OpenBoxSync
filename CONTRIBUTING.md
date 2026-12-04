# Contributing Protocol

[← Back to README](README.md) · [Building from Source](docs/BUILDING.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

Thank you for contributing to **OpenBoxSync**! Suggestions, bug reports, real-hardware ARM64 (`aarch64`) and non-KDE file-manager test reports, and pull requests are all very welcome.

> **Unofficial — not affiliated with Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** of any kind under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** (see [`LICENSE`](LICENSE)).

---

## 1. Cloning & Setting Up Your Development Environment

To clone this project locally, issue:

```shell
git clone https://github.com/Hananel-Hazan/OpenBoxSync.git
cd OpenBoxSync
```

Install the stable Rust toolchain (`rustc`, `cargo`, `clippy`, `rustfmt`) via [`rustup`](https://rustup.rs/):

```shell
rustup toolchain install stable
rustup component add clippy rustfmt
```

On Ubuntu / Debian Linux, install the system headers, `fuse3` test support, and packaging tools required to build, test, and package the portable `.AppImage` (see [`docs/BUILDING.md`](docs/BUILDING.md) for optional KF6 Dolphin plugin and `aarch64` cross-compile dependencies):

```shell
sudo apt-get update && sudo apt-get install -y \
  binutils cmake fuse3 pkg-config python3 squashfs-tools curl \
  libgl1-mesa-dev libwayland-dev libxkbcommon-dev \
  libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

Verify that formatting, static analysis, and all workspace unit and integration tests pass before making changes:

```shell
./scripts/run-tests.sh
```

*(Optional: run `./scripts/run-tests.sh --install-git-hook` once to install a local `.git/hooks/pre-push` check so broken changes can never be pushed accidentally.)*

---

## 2. Branching & Git Workflow

All development must take place on a feature or bugfix branch separate from `main`.

1. **Create and switch to a branch:**
   ```shell
   git checkout -b <branch-name>
   ```
   Use a concise, descriptive branch name (e.g., `fix-403-readonly` or `feat-govcloud-preset`).

2. **Check modified files and format your code:**
   ```shell
   git status
   cargo fmt --all
   ```

3. **Run all mandatory verification gates before committing:**
   ```shell
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   ./scripts/build-appimage.sh
   ```

4. **Commit with a clear, descriptive message:**
   ```shell
   git add -A
   git commit -m "Short, descriptive summary of changes"
   ```

5. **Sync with `main` before opening a Pull Request:**
   ```shell
   git fetch origin
   git rebase origin/main
   ```
   Resolve any conflicts, re-run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`, and push your branch:
   ```shell
   git push -u origin <branch-name>
   ```

6. **Open a Pull Request against `main`:**
   Open a pull request on [GitHub](https://github.com/Hananel-Hazan/OpenBoxSync/pulls), complete the PR checklist, and request maintainer review. Code review is required for all changes merged into `main`.

---

## 3. Non-Negotiable Architectural & Regression Invariants

Every pull request is reviewed and gated against OpenBoxSync's core invariants (documented in [`ARCHITECTURE.md`](ARCHITECTURE.md)):

1. **Strict Regression Discipline (Never Weaken Existing Tests):**
   - **Never delete, disable, or weaken existing unit or integration tests** to make a change pass.
   - Every bug fix or new feature must include deterministic unit tests or `wiremock` integration tests reproducing the scenario.
2. **Zero GUI / GPU / `libfuse` Bloat in the Daemon (`openboxsync`):**
   - Never link Wayland, X11, OpenGL, Vulkan, GTK, Qt, `libdbus`, OpenSSL, or `libfuse` into `openboxsync`. All GUI code lives strictly inside the short-lived `openboxsync-ui` helper binary so closing the window releases 100% of GUI/GPU RAM, and `OnlineOnly` mounts speak `/dev/fuse` natively in Rust.
   - `./scripts/build-appimage.sh` enforces this invariant automatically via `readelf -d` (and native `ldd`).
3. **Zero Unselected & Unpinned SQLite Bloat:**
   - Never store unselected remote Box folders/files or unpinned clean `OnlineOnly` items in SQLite.
   - Preserve `journal_mode = WAL`, `auto_vacuum = INCREMENTAL`, the 1,000-row `activity_log` ring-buffer trigger, `PRAGMA incremental_vacuum` on deselect, and the `2 × 5 MB` rotating log cap.
4. **Strict `.AppImage.home`, Host Subprocess & Opt-In Badge Isolation:**
   - All config, auth tokens (`0600`), SQLite DB, Unix socket (`run.sock`, `0600`), default hydration cache, temp files, and logs live inside the configured state directory (`.AppImage.home` in portable mode or `~/.local/share/openboxsync` in standard mode).
   - Always resolve the real OS user home via `/etc/passwd` (`RealUserHome::resolve()`) for default `~/Box` sync paths, strictly opt-in `.desktop` and file-manager badge files, and `sanitize_host_command_env` when spawning host desktop utilities (`xdg-open`, `kdialog`, `zenity`, `fusermount3`).
5. **Data, Read-Only & Deletion Safety:**
   - Never move remotely-deleted files to `$HOME/.local/share/Trash`; unlink clean synced copies directly on Linux.
   - Always preserve `/etc/machine-id`, mount presence, `.openboxsync-root` (and legacy `.boxsync-root`) UUID marker checks, the `> 50` local delete circuit breaker, and non-destructive `403` read-only local copy preservation.
   - Never evict dirty unsynced `OnlineOnly` edits from hydration staging before Box confirms upload.
   - Never log or print raw OAuth `client_secret`, `access_token`, or `refresh_token` values.

---

## 4. AI-Assisted Contributions

LLM and AI-assisted improvements of all kinds are welcome—**provided there is a human behind the wheel**:

- **Read, understand, and own the diff:** You must understand what every changed line does, why it is safe for users' files, and be able to explain and maintain it during review. Unreviewed drive-by AI PRs will be closed.
- **Run the real gates locally:** Verify `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `./scripts/build-appimage.sh` yourself before opening the PR.
- **Be transparent:** Mention in your PR description that an AI tool assisted (commit trailers like `Co-Authored-By:` are welcome). Disclosure is helpful review context, not a penalty.
- **Point your tool at the invariants:** Have your coding assistant read [`ARCHITECTURE.md`](ARCHITECTURE.md) and Section 3 above before editing code.

---

## 5. Licensing

By submitting a contribution to OpenBoxSync, you agree that your contribution will be licensed under the project's license: **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** (see [`LICENSE`](LICENSE)).
