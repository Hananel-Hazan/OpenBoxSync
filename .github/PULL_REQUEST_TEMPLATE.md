## Summary

<!-- Briefly describe what this PR changes and why. Link any related GitHub issue (e.g., Fixes #123). -->

## Verification & Invariant Checklist

- [ ] `cargo test --workspace` passes with zero failures.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
- [ ] `./scripts/build-appimage.sh` succeeds, including the `ldd` zero-GUI/GPU/libdbus/OpenSSL link gate on `target/release/openboxsync`.
- [ ] New unit or `wiremock` integration tests cover the added/fixed behavior, and **no existing regression tests were deleted or weakened**.
- [ ] Unselected Box folders/files are never stored in SQLite (`WAL` + `auto_vacuum = INCREMENTAL` preserved).
- [ ] `.AppImage.home` isolation and `RealUserHome` host-subprocess sanitization (`xdg-open`, `kdialog`, `zenity`) are preserved.
- [ ] Deletion, mount, `machine_id`, and `.openboxsync-root` / `.boxsync-root` safety invariants are preserved.
- [ ] I agree that this contribution is licensed under `AGPL-3.0-or-later` (`LICENSE`).

## Notes for Reviewers

<!-- Optional: highlight subtle edge cases, migration considerations, or manual desktop testing performed. -->
