#!/usr/bin/env python3
"""Prune superseded Cargo build cache generations and temporary packaging staging.

Supports both classic Cargo `target/<profile>/{deps,build,.fingerprint}` layouts and
Cargo 1.9x+ nested `target/<profile>/build/<crate>/<16hex>/{fingerprint,out}` layouts,
keeping active incremental compilation warm while bounding `target/` disk usage.
"""
from __future__ import annotations

import argparse
import fcntl
import os
import re
import shutil
import sys
from pathlib import Path

HASH_DIR_RE = re.compile(r"^(?P<stem>.+)-(?P<hash>[0-9a-z]{13,16})$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
DEPS_FILE_RE = re.compile(r"^(?P<stem>.+)-(?P<hash>[0-9a-f]{16})(?P<ext>\..+)?$")


def open_paths() -> set[str]:
    """Return absolute paths currently held open by processes owned by this user."""
    out: set[str] = set()
    proc = Path("/proc")
    if not proc.is_dir():
        return out
    for fd_dir in proc.glob("[0-9]*/fd"):
        try:
            for fd in fd_dir.iterdir():
                try:
                    target = os.readlink(fd)
                    if target.startswith("/"):
                        out.add(target)
                except OSError:
                    pass
        except OSError:
            pass
    return out


def is_busy(path: Path, busy: set[str]) -> bool:
    s = str(path)
    prefix = s + "/"
    return any(b == s or b.startswith(prefix) for b in busy)


def cargo_lock_busy(lock_path: Path, busy: set[str] | None = None) -> bool:
    """Return True if an active Cargo process holds an advisory lock on `lock_path`."""
    if not lock_path.is_file():
        return False
    if busy and str(lock_path) in busy:
        return True
    try:
        fh = open(lock_path, "r+", encoding="utf-8", errors="ignore")
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            return False
    finally:
        fh.close()


def tree_stats(path: Path) -> tuple[int, float]:
    """Return `(total_bytes, newest_mtime)` for a file or directory tree."""
    try:
        st = path.lstat()
    except OSError:
        return 0, 0.0
    if not path.is_dir() or path.is_symlink():
        return st.st_size, st.st_mtime
    total = st.st_size
    newest = st.st_mtime
    for root, _, files in os.walk(path):
        try:
            rst = os.lstat(root)
            newest = max(newest, rst.st_mtime)
        except OSError:
            pass
        for name in files:
            fp = os.path.join(root, name)
            try:
                fst = os.lstat(fp)
                total += fst.st_size
                newest = max(newest, fst.st_mtime)
            except OSError:
                pass
    return total, newest


def remove_entry(path: Path, busy: set[str], dry_run: bool) -> int:
    if is_busy(path, busy):
        return 0
    size, _ = tree_stats(path)
    if dry_run:
        return size
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
        return size
    except OSError:
        return 0


def prune_hashed_subdirs(parent: Path, keep: int, busy: set[str], dry_run: bool) -> tuple[int, int]:
    """Keep the `keep` newest `<stem>-<hash>` subdirectories per `<stem>` under `parent`."""
    if not parent.is_dir():
        return 0, 0
    groups: dict[str, list[tuple[float, Path]]] = {}
    for child in parent.iterdir():
        if not child.is_dir() or child.is_symlink():
            continue
        m = HASH_DIR_RE.match(child.name)
        if not m:
            continue
        _, newest = tree_stats(child)
        groups.setdefault(m.group("stem"), []).append((newest, child))

    reclaimed = 0
    removed = 0
    for entries in groups.values():
        if len(entries) <= keep:
            continue
        entries.sort(key=lambda item: item[0], reverse=True)
        for _, old_dir in entries[keep:]:
            freed = remove_entry(old_dir, busy, dry_run)
            if freed or dry_run:
                reclaimed += freed
                removed += 1
    return removed, reclaimed


def prune_nested_cargo_build_dir(
    build_dir: Path, keep_gens: int, keep_bins: int, busy: set[str], dry_run: bool
) -> tuple[int, int]:
    """Prune Cargo 1.9x+ nested `build/<crate>/<16hex>/{fingerprint,out}` unit directories."""
    if not build_dir.is_dir():
        return 0, 0
    removed = 0
    reclaimed = 0
    for crate_dir in build_dir.iterdir():
        if not crate_dir.is_dir() or crate_dir.is_symlink() or HASH_DIR_RE.match(crate_dir.name):
            continue
        units: dict[tuple[tuple[str, ...], bool], list[tuple[float, Path]]] = {}
        for unit_dir in crate_dir.iterdir():
            if not unit_dir.is_dir() or unit_dir.is_symlink() or not HEX16_RE.match(unit_dir.name):
                continue
            fp_dir = unit_dir / "fingerprint"
            out_dir = unit_dir / "out"
            json_keys = (
                tuple(sorted(p.name for p in fp_dir.glob("*.json")))
                if fp_dir.is_dir()
                else ("__build_script_out__",)
            )
            has_exec = False
            if out_dir.is_dir():
                try:
                    has_exec = any(
                        p.is_file() and not p.is_symlink() and not p.name.endswith(".so") and (p.stat().st_mode & 0o111)
                        for p in out_dir.iterdir()
                    )
                except OSError:
                    has_exec = False
            _, newest = tree_stats(unit_dir)
            units.setdefault((json_keys, has_exec), []).append((newest, unit_dir))
        for (_, has_exec), entries in units.items():
            limit = keep_bins if has_exec else keep_gens
            if len(entries) <= limit:
                continue
            entries.sort(key=lambda item: item[0], reverse=True)
            for _, old_unit in entries[limit:]:
                freed = remove_entry(old_unit, busy, dry_run)
                if freed or dry_run:
                    reclaimed += freed
                    removed += 1
    return removed, reclaimed


def prune_deps_dir(deps_dir: Path, keep_gens: int, keep_bins: int, busy: set[str], dry_run: bool) -> tuple[int, int]:
    """Prune superseded linked test/bin executables and old crate hash generations in `deps/`."""
    if not deps_dir.is_dir():
        return 0, 0

    exec_groups: dict[str, list[tuple[float, str, Path]]] = {}
    gen_groups: dict[str, dict[str, list[Path]]] = {}
    gen_mtime: dict[tuple[str, str], float] = {}

    for entry in deps_dir.iterdir():
        if entry.is_dir() or entry.is_symlink():
            continue
        m = DEPS_FILE_RE.match(entry.name)
        if not m:
            continue
        stem = m.group("stem")
        h = m.group("hash")
        ext = m.group("ext") or ""
        try:
            st = entry.lstat()
        except OSError:
            continue

        if ext == "" and (st.st_mode & 0o111):
            exec_groups.setdefault(stem, []).append((st.st_mtime, h, entry))
            continue

        norm_stem = stem[3:] if stem.startswith("lib") and ext in (".rlib", ".rmeta", ".d", ".so") else stem
        gen_groups.setdefault(norm_stem, {}).setdefault(h, []).append(entry)
        key = (norm_stem, h)
        gen_mtime[key] = max(gen_mtime.get(key, 0.0), st.st_mtime)

    removed = 0
    reclaimed = 0

    for stem, bins in exec_groups.items():
        if len(bins) <= keep_bins:
            continue
        bins.sort(key=lambda item: item[0], reverse=True)
        for _, h, bin_path in bins[keep_bins:]:
            freed = remove_entry(bin_path, busy, dry_run)
            if freed or dry_run:
                reclaimed += freed
                removed += 1
            dep_companion = deps_dir / f"{stem}-{h}.d"
            has_lib_artifacts = any(
                (deps_dir / f"{prefix}{stem}-{h}{suffix}").exists()
                for prefix in ("", "lib")
                for suffix in (".rlib", ".rmeta", ".so")
            )
            if dep_companion.is_file() and not has_lib_artifacts:
                freed_d = remove_entry(dep_companion, busy, dry_run)
                if freed_d or dry_run:
                    reclaimed += freed_d
                    removed += 1

    for norm_stem, by_hash in gen_groups.items():
        if len(by_hash) <= keep_gens:
            continue
        ordered_hashes = sorted(by_hash.keys(), key=lambda h: gen_mtime.get((norm_stem, h), 0.0), reverse=True)
        for old_hash in ordered_hashes[keep_gens:]:
            for artifact in by_hash[old_hash]:
                if not artifact.exists():
                    continue
                freed = remove_entry(artifact, busy, dry_run)
                if freed or dry_run:
                    reclaimed += freed
                    removed += 1

    return removed, reclaimed


def iter_profile_dirs(target_dir: Path) -> list[Path]:
    profiles: list[Path] = []
    for name in ("debug", "release"):
        p = target_dir / name
        if p.is_dir():
            profiles.append(p)
    for sub in target_dir.iterdir():
        if not sub.is_dir() or sub.is_symlink() or sub.name in ("debug", "release", "appimage", "tmp"):
            continue
        for name in ("debug", "release"):
            p = sub / name
            if p.is_dir():
                profiles.append(p)
    return profiles


def prune_staging(target_dir: Path, busy: set[str], dry_run: bool) -> tuple[int, int]:
    removed = 0
    reclaimed = 0
    appimage_dir = target_dir / "appimage"
    if appimage_dir.is_dir():
        for child in appimage_dir.iterdir():
            if child.name.endswith((".AppDir", ".squashfs", ".tmp")):
                freed = remove_entry(child, busy, dry_run)
                if freed or dry_run:
                    reclaimed += freed
                    removed += 1
    tmp_dir = target_dir / "tmp"
    if tmp_dir.is_dir():
        for child in tmp_dir.iterdir():
            freed = remove_entry(child, busy, dry_run)
            if freed or dry_run:
                reclaimed += freed
                removed += 1
    return removed, reclaimed


def human_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TiB"


def prune_target(target_dir: Path, keep_gens: int, keep_bins: int, dry_run: bool) -> tuple[int, int, bool]:
    if not target_dir.is_dir():
        return 0, 0, False
    busy = open_paths()
    if cargo_lock_busy(target_dir / ".cargo-lock", busy):
        return 0, 0, True

    removed, reclaimed = prune_staging(target_dir, busy, dry_run)

    for profile_dir in iter_profile_dirs(target_dir):
        if cargo_lock_busy(profile_dir / ".cargo-lock", busy):
            continue
        for subdir_name in ("incremental", "build", ".fingerprint"):
            r, b = prune_hashed_subdirs(profile_dir / subdir_name, keep_gens, busy, dry_run)
            removed += r
            reclaimed += b
        r, b = prune_nested_cargo_build_dir(profile_dir / "build", keep_gens, keep_bins, busy, dry_run)
        removed += r
        reclaimed += b
        r, b = prune_deps_dir(profile_dir / "deps", keep_gens, keep_bins, busy, dry_run)
        removed += r
        reclaimed += b

    return removed, reclaimed, False


def main() -> int:
    repo_default = Path(__file__).resolve().parents[1] / "target"
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target", nargs="?", default=str(repo_default), help="Cargo target directory to prune")
    # One current build (clippy, tests, debug and release) already holds up to 5 live variants of a crate.
    # Lower values delete live artifacts, so every later build recompiles them.
    ap.add_argument("--keep-generations", type=int, default=5, help="Hash generations to retain per crate stem")
    ap.add_argument("--keep-test-bins", type=int, default=2, help="Linked test/bin executables to retain per stem")
    ap.add_argument("--dry-run", action="store_true", help="Report what would be pruned without deleting")
    ap.add_argument("--quiet", action="store_true", help="Suppress output unless an error occurs")
    args = ap.parse_args()

    target_dir = Path(args.target).resolve()
    removed, reclaimed, locked = prune_target(
        target_dir,
        keep_gens=max(2, args.keep_generations),
        keep_bins=max(1, args.keep_test_bins),
        dry_run=args.dry_run,
    )
    if not args.quiet:
        if locked:
            print(f"==> Build cache prune skipped (active Cargo lock on {target_dir})")
        elif removed > 0 or args.dry_run:
            verb = "Would prune" if args.dry_run else "Pruned"
            print(f"==> {verb} {removed} stale build artifact(s) ({human_bytes(reclaimed)}) from {target_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
