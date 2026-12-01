## Summary

<!-- Briefly describe what this PR changes and why. Link any related GitHub issue (e.g., Fixes #123). -->

## Verification & Invariant Checklist

- [ ] `cargo test --workspace` passes with zero failures.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
- [ ] `./scripts/build-appimage.sh` succeeds, including the `readelf -d` + `ldd` zero-GUI/GPU/Qt/GTK/`libdbus`/OpenSSL/`libfuse` link gate on `target/release/openboxsync`.
- [ ] New unit or `wiremock` integration tests cover the added/fixed behavior, and **no existing regression tests were deleted or weakened**.
- [ ] Unselected Box folders/files and unpinned clean `OnlineOnly` items are never stored in SQLite (`WAL` + `auto_vacuum = INCREMENTAL` preserved).
- [ ] `.AppImage.home` isolation, `RealUserHome` host-subprocess sanitization (`xdg-open`, `kdialog`, `zenity`, `fusermount3`), and strictly opt-in badge boundaries are preserved.
- [ ] Deletion, mount, `machine_id`, `.openboxsync-root` / `.boxsync-root`, `403` read-only, and dirty-edit lock safety invariants are preserved.
- [ ] If an AI/LLM tool assisted with this PR, I have noted it below, and I have personally reviewed, understood, and tested every change.
- [ ] I agree that this contribution is licensed under `AGPL-3.0-or-later` (`LICENSE`).

## Notes for Reviewers

<!-- Optional: highlight subtle edge cases, migration considerations, manual desktop/ARM64 testing performed, or note any AI/LLM assistance used. -->
