## What this changes and why

<!-- Briefly describe what this PR changes and why. Link any related GitHub issue (e.g., Fixes #123). -->

## Verification & Invariant Checklist

- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass locally.
- [ ] `./scripts/build-appimage.sh` (on Linux) succeeds, including the `readelf -d` + `ldd` zero-GUI/GPU/Qt/GTK/`libdbus`/OpenSSL/`libfuse` link gate on `openboxsync`.
- [ ] New unit or `wiremock` integration tests cover the added or fixed behavior.
- [ ] I did not remove tests, weaken assertions, or add `#[ignore]` / `#[cfg(...)]` skips. If I changed an existing test or build script, I explain each one below (the `weakened-tests` check lists them).
- [ ] Unselected Box folders/files and unpinned clean `OnlineOnly` items are never stored in SQLite (`WAL` + `auto_vacuum = INCREMENTAL` preserved).
- [ ] Portable `.home` isolation, real-home host-subprocess sanitization, and strictly opt-in badge boundaries are preserved.
- [ ] Deletion, mount, `machine_id`, `.openboxsync-root` / `.boxsync-root`, `403` read-only, and dirty-edit lock safety invariants are preserved.
- [ ] If this is a user-visible change, I updated `CHANGELOG.md` (and `README.md` if it adds or changes a headline feature).
- [ ] I agree that this contribution is licensed under `AGPL-3.0-or-later` (`LICENSE`).

## AI assistance

<!-- Tick exactly one box (checked by the `AI statement` check). See "AI-assisted contributions" in CONTRIBUTING.md. -->

- [ ] No AI tools were used.
- [ ] AI tools were used, and I (a human) have read every changed line, run the tests myself, and can explain the change in my own words.

Tools used and for which parts:

## Notes for Reviewers

<!-- Optional: explain any changed tests/scripts, subtle edge cases, migration notes, or manual Linux/Windows/ARM64 testing performed. -->
