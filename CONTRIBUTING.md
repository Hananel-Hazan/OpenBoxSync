# Contributing Protocol

[← Back to README](README.md) · [Building from Source](docs/BUILDING.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

Thank you for contributing to **OpenBoxSync**! Suggestions, bug reports, Linux/Windows/ARM64 test reports, and pull requests are all very welcome.

> **Unofficial — not affiliated with Box, Inc.** "Box" is a trademark of Box, Inc.  
> **Provided "AS IS" without warranty** of any kind under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** (see [`LICENSE`](LICENSE)).

---

## 1. AI-Assisted Contributions

You are welcome to use AI tools to find bugs in OpenBoxSync and to improve it. A person must stay responsible for the work:

- **You are the author.** The person who opens the pull request answers for every line in it, whoever or whatever wrote it.
- **Read it and run it yourself.** Before you open the pull request, read every changed line, run the tests on your own machine, and make sure you can explain the change in your own words.
- **No autonomous agents.** An AI agent may not open pull requests, push commits, or post comments on its own. A pull request stating that no human has reviewed the code is put on hold until its author has.
- **Say what you used.** Fill in the `## AI assistance` section of the pull request template: which tools, and for which parts. A CI check (`ai-statement`) makes sure the section is filled in.
- **Answer review questions yourself.** The maintainer may ask you about the design of the change. Please answer in your own words, not with AI-generated text (translation and grammar help are fine).
- **Point your tool at the invariants.** Have your coding assistant read [`ARCHITECTURE.md`](ARCHITECTURE.md) and Section 4 below before editing code.

This follows the policies of [NumPy](https://numpy.org/devdocs/dev/ai_policy.html) and [LLVM](https://llvm.org/docs/AIToolPolicy.html).

---

## 2. Cloning & Setting Up Your Development Environment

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

On **Ubuntu / Debian Linux**, install the system headers, `fuse3` test support, and packaging tools required to build, test, and package the portable `.AppImage` (see [`docs/BUILDING.md`](docs/BUILDING.md) for optional KF6 Dolphin plugin, `aarch64` cross-compile, and **Windows 10/11 MSVC** build instructions):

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

*(Optional: run `./scripts/run-tests.sh --install-git-hook` once to install a local `.git/hooks/pre-push` check so broken changes are caught before pushing.)*

Notable user-visible changes are recorded in [`CHANGELOG.md`](CHANGELOG.md) (and headline features in [`README.md`](README.md)); please update them in your pull request when appropriate.

---

## 3. Branching, Signed Commits & Git Workflow

All development takes place on a branch separate from `main`. Direct pushes, force-pushes, and branch deletions are blocked on protected branches, and commits reaching `main` must be signed (SSH or GPG).

1. **Create and switch to a branch:**
   ```shell
   git checkout -b <branch-name>
   ```
   Use a concise, descriptive branch name (e.g., `fix-403-readonly` or `feat-govcloud-preset`).

2. **Format your code and check modified files:**
   ```shell
   cargo fmt --all
   git status
   ```

3. **Run all mandatory verification gates before committing:**
   ```shell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ./scripts/build-appimage.sh   # on Linux
   ```

4. **Commit with a signed, clear, descriptive message:**
   ```shell
   git add <files>
   git commit -S -m "Short, descriptive summary of changes"
   ```

5. **Sync with `main` before opening a Pull Request:**
   ```shell
   git fetch origin
   git rebase origin/main
   ```
   Resolve any conflicts, re-run the checks above, and push your branch:
   ```shell
   git push -u origin <branch-name>
   ```

6. **Open a Pull Request against `main`:**
   Open a pull request on [GitHub](https://github.com/Hananel-Hazan/OpenBoxSync/pulls), complete the PR checklist and the `## AI assistance` section, and request maintainer review. Code review is required for all changes merged into `main`, and files listed in [`.github/CODEOWNERS`](.github/CODEOWNERS) require a code owner's approval.

---

## 4. Non-Negotiable Architectural & Test-Guard Invariants

Every pull request is reviewed and gated against OpenBoxSync's core invariants (documented in [`ARCHITECTURE.md`](ARCHITECTURE.md)):

1. **Strict Regression, Compatibility & Speed Discipline (`weakened-tests`, `bug-test`, `bench`, `policy-guard`):**
   - **Never delete, disable, or weaken existing unit or integration tests** (or silently rewrite frozen compatibility fixtures under `crates/openboxsync-core/tests/fixtures/compat/`) to make a change pass.
   - **Bug fixes need a failing-before-fix test (`bug-test`):** When production Rust code under `crates/*/src/` changes, `.github/scripts/fails_before_fix.py` runs your added/changed tests on `main`'s code and on your change and requires at least one to fail on `main` and pass with your fix. For pure refactors, speed-ups, or new features, a maintainer adds the `no-bug-test` label after review.
   - **No weakened tests or unreviewed gate edits (`weakened-tests`):** `.github/scripts/weakened_tests.py` flags deleted tests, newly added `#[ignore]` / `#[cfg(...)]` skips, reduced assertion counts, early returns before assertions, changed golden compatibility fixtures, and edits to test/build/link-gate scripts (`scripts/run-tests.sh`, `scripts/build-*.sh`, `Cargo.toml`, `crates/*/build.rs`). Run locally:
     ```shell
     python3 .github/scripts/weakened_tests.py --base origin/main --head HEAD
     ```
     If a legitimate change triggers a finding, explain each item in the PR description; a maintainer reviews it and adds `tests-changed-ok`.
   - **Performance, memory-leak & resource budgets (`bench` + real-process leak/CPU gate):** Every PR runs alternating release-mode A/B hot-path benchmarks (`.github/scripts/bench_ab.py`, failing on clear `> 2x` slowdowns), live multi-cycle real-daemon memory/FD/SQLite/idle-CPU leak checks, and release artifact size + standalone idle RAM/CPU checks (`.github/scripts/check_release_budgets.py`). Run the full merge gate locally with `./scripts/run-tests.sh --merge-gate`.
   - **License, architecture & privacy policy (`policy-guard`):** `.github/scripts/check_repo_policies.py` verifies `openboxsync-core` and `openboxsync-daemon` stay free of GUI/GPU/OpenSSL/`libfuse`/`libdbus` crates, every resolved crate license is `AGPL-3.0-or-later` compatible, and zero secrets or editor auto-run hooks enter tracked files.
2. **Zero GUI / GPU / `libfuse` Bloat in the Daemon (`openboxsync`):**
   - Never link Wayland, X11, OpenGL, Vulkan, GTK, Qt, `libdbus`, OpenSSL, or `libfuse` into `openboxsync`. All GUI code lives strictly inside the short-lived `openboxsync-ui` helper binary so closing the window releases 100% of GUI/GPU RAM, and `OnlineOnly` mounts speak `/dev/fuse` natively in Rust on Linux (and `CfApi` on Windows).
   - `./scripts/build-appimage.sh` enforces this invariant automatically via `readelf -d` (and native `ldd`).
3. **Zero Unselected & Unpinned SQLite Bloat:**
   - Never store unselected remote Box folders/files or unpinned clean `OnlineOnly` items in SQLite.
   - Preserve `journal_mode = WAL`, `auto_vacuum = INCREMENTAL`, the 1,000-row `activity_log` ring-buffer trigger, `PRAGMA incremental_vacuum` on deselect, and the `2 × 5 MB` rotating log cap.
4. **Strict Portable State, Host Subprocess & Opt-In Badge Isolation:**
   - All config, auth tokens (`0600` / NTFS owner-only ACL + DPAPI), SQLite DB, IPC socket/pipe, default hydration cache, temp files, and logs live inside the configured state directory (`.AppImage.home` / `<exe>.home` in portable mode or standard per-user app data dir).
   - Always resolve the real OS user home via `/etc/passwd` (`RealUserHome::resolve()`) on Linux (or Known Folders on Windows) for default `~/Box` sync paths, strictly opt-in launchers/badges, and `sanitize_host_command_env` when spawning host desktop utilities.
5. **Data, Read-Only & Deletion Safety:**
   - Never move remotely-deleted files to `$HOME/.local/share/Trash`; unlink clean synced copies directly on Linux.
   - Always preserve machine ID, mount presence, `.openboxsync-root` (and legacy `.boxsync-root`) UUID marker checks, the `> 50` local delete circuit breaker, and non-destructive `403` read-only local copy preservation.
   - Never evict dirty unsynced `OnlineOnly` edits from hydration staging before Box confirms upload.
   - Never log or print raw OAuth `client_secret`, `access_token`, `refresh_token`, or alert email passwords.

---

## 5. Licensing

By submitting a contribution to OpenBoxSync, you agree that your contribution will be licensed under the project's license: **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** (see [`LICENSE`](LICENSE)).
