#!/usr/bin/env python3
"""Verify that a Rust bug-fix pull request includes a test that fails on base and passes on head.

Mirrors BindsNET's `fails_before_fix.py` for OpenBoxSync's Cargo workspace:
- Skips cleanly when no non-test production code under `crates/*/src/` changed
  (docs, workflows, scripts, or test-only changes).
- Skips cleanly when a maintainer has applied the `no-bug-test` label (for pure
  refactors, speed-ups, or brand-new features).
- Identifies every test function added or modified in `<head>`.
- Checks out `<base>` in a temporary `git worktree` (always cleaned up), overlays
  ONLY the added/changed test code (integration test files under `crates/*/tests/`,
  dedicated `*tests.rs` submodules, or `#[cfg(test)]` blocks inside modified source
  files) onto `<base>`'s production code, and runs those exact test functions on
  `<base>` and `<head>`.
- Passes when at least one added/modified test compiles and FAILS on `<base>` and
  every targeted test PASSES on `<head>`.

Exit code 0 on pass/skip, 1 on failure, 2 on tool error.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SKIP_LABEL = "no-bug-test"
CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def load_weakened_tests_module():
    script_path = Path(__file__).resolve().parent / "weakened_tests.py"
    spec = importlib.util.spec_from_file_location("weakened_tests", script_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["weakened_tests"] = mod
    spec.loader.exec_module(mod)
    return mod


def git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout


def git_show(rev: str, path: str, cwd: Path) -> str | None:
    proc = subprocess.run(
        ["git", "show", f"{rev}:{path}"],
        cwd=str(cwd),
        capture_output=True,
        text=True,
    )
    return proc.stdout if proc.returncode == 0 else None


def is_dedicated_test_file(rel: str) -> bool:
    if not rel.startswith("crates/") or not rel.endswith(".rs"):
        return False
    p = Path(rel)
    if "/tests/" in rel:
        return True
    if p.name in ("tests.rs", "test_support.rs") or p.name.endswith("_tests.rs"):
        return True
    return False


def is_production_rust_file(rel: str) -> bool:
    if not rel.startswith("crates/") or not rel.endswith(".rs"):
        return False
    if rel.startswith("crates/openboxsync-test-support/"):
        return False
    if "/examples/" in rel or "/benches/" in rel:
        return False
    return not is_dedicated_test_file(rel)


def extract_cfg_test_spans(src: str, wt_mod) -> list[tuple[int, int]]:
    """Find character spans of `#[cfg(test)] mod ... { ... }` blocks in a Rust source file."""
    clean = wt_mod.strip_comments_and_strings(src)
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        m = CFG_TEST_RE.search(clean, pos)
        if not m:
            break
        start = m.start()
        # Look ahead for `mod <name> {`
        lookahead = clean[m.end() : m.end() + 200]
        mod_m = re.match(r"[\s]*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{", lookahead)
        if mod_m:
            open_brace = m.end() + mod_m.end() - 1
            close_brace = wt_mod.find_matching_brace(clean, open_brace)
            spans.append((start, close_brace + 1))
            pos = close_brace + 1
        else:
            pos = m.end()
    return spans


def strip_cfg_test_blocks(src: str, wt_mod) -> str:
    spans = extract_cfg_test_spans(src, wt_mod)
    if not spans:
        return src
    parts: list[str] = []
    last = 0
    for s, e in spans:
        parts.append(src[last:s])
        last = e
    parts.append(src[last:])
    return "".join(parts)


def overlay_cfg_test_blocks(base_src: str, head_src: str, wt_mod) -> str:
    """Replace base's inline `#[cfg(test)] mod ...` blocks with head's test blocks
    while keeping 100% of base's production code untouched."""
    head_spans = extract_cfg_test_spans(head_src, wt_mod)
    if not head_spans:
        return base_src
    base_without_tests = strip_cfg_test_blocks(base_src, wt_mod).rstrip()
    head_blocks = "\n\n".join(head_src[s:e] for s, e in head_spans)
    return base_without_tests + "\n\n" + head_blocks + "\n"


def crate_and_target_for_file(rel: str) -> tuple[str, list[str]] | None:
    parts = Path(rel).parts
    if len(parts) < 3 or parts[0] != "crates":
        return None
    crate = parts[1]
    if parts[2] == "tests":
        # Integration test target: either `crates/<crate>/tests/<name>.rs` or `crates/<crate>/tests/<suite>/...`
        if len(parts) == 4 and parts[3].endswith(".rs"):
            suite = parts[3][:-3]
            return crate, ["--test", suite]
        if len(parts) >= 5:
            suite = parts[3]
            return crate, ["--test", suite]
        return crate, ["--tests"]
    if parts[2] == "src":
        if len(parts) == 4 and parts[3] == "main.rs":
            bin_name = "openboxsync" if crate == "openboxsync-daemon" else crate
            return crate, ["--bin", bin_name]
        return crate, ["--lib"]
    return None


def find_changed_test_functions(
    base: str,
    head: str,
    changed_rs: list[tuple[str, str]],
    repo_root: Path,
    wt_mod,
) -> dict[tuple[str, tuple[str, ...]], list[str]]:
    """Return {(crate, target_args): [test_fn_name, ...]} for tests added or edited in head."""
    targets: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    for status, rel in changed_rs:
        if status == "D":
            continue
        head_src = git_show(head, rel, repo_root)
        if head_src is None:
            continue
        base_src = git_show(base, rel, repo_root) or ""
        base_tests = wt_mod.extract_tests(base_src)
        head_tests = wt_mod.extract_tests(head_src)
        changed_names: list[str] = []
        # Check diff hunks or compare test function bodies cleanly
        for fn_name in sorted(head_tests.keys()):
            clean_name = fn_name.split("#", 1)[0]
            if fn_name not in base_tests:
                changed_names.append(clean_name)
            else:
                # Also include modified existing test functions whose source changed
                pat = re.compile(rf"\bfn\s+{re.escape(clean_name)}\b")
                bm = pat.search(base_src)
                hm = pat.search(head_src)
                if bm and hm:
                    b_open = base_src.find("{", bm.end())
                    h_open = head_src.find("{", hm.end())
                    if b_open != -1 and h_open != -1:
                        b_body = base_src[b_open : wt_mod.find_matching_brace(base_src, b_open) + 1]
                        h_body = head_src[h_open : wt_mod.find_matching_brace(head_src, h_open) + 1]
                        if b_body != h_body:
                            changed_names.append(clean_name)
        if changed_names:
            ct = crate_and_target_for_file(rel)
            if ct:
                crate, targ = ct
                key = (crate, tuple(targ))
                bucket = targets.setdefault(key, [])
                for name in changed_names:
                    if name not in bucket:
                        bucket.append(name)
    return targets


def run_cargo_test_subset(
    cwd: Path,
    target_dir: Path,
    crate: str,
    target_args: tuple[str, ...],
    fn_names: list[str],
) -> tuple[int, str, str]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = ["cargo", "test", "-p", crate, *target_args, "--no-fail-fast", "--", *fn_names]
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def parse_test_outcomes(stdout: str) -> tuple[list[str], list[str]]:
    passed = re.findall(r"^test (\S+) \.\.\. ok$", stdout, re.M)
    failed = re.findall(r"^test (\S+) \.\.\. FAILED$", stdout, re.M)
    return passed, failed


def write_summary(summary_path: str | None, heading: str, lines: list[str]) -> None:
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8") as fh:
        fh.write(f"\n## {heading}\n\n" + "\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Base commit SHA")
    parser.add_argument("--head", required=True, help="Head commit SHA")
    parser.add_argument("--labels", default="", help="Comma-separated PR labels")
    parser.add_argument("--summary", default="", help="Optional path to GITHUB_STEP_SUMMARY")
    args = parser.parse_args(argv)

    repo_root = Path(git(["rev-parse", "--show-toplevel"], Path.cwd()).strip())
    labels = {lbl.strip() for lbl in args.labels.split(",") if lbl.strip()}
    if SKIP_LABEL in labels:
        msg = f"Skipped via maintainer label `{SKIP_LABEL}`."
        print(f"bug-test: {msg}")
        write_summary(args.summary or None, "Bug-Fix Proof Check (`bug-test`)", [msg])
        return 0

    raw_diff = git(["diff", "--name-status", "--no-renames", args.base, args.head], repo_root)
    changed_all: list[tuple[str, str]] = []
    for line in raw_diff.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t", 1)
        if len(parts) == 2:
            changed_all.append((parts[0].strip(), parts[1].strip()))

    wt_mod = load_weakened_tests_module()

    prod_changes = []
    for status, rel in changed_all:
        if not is_production_rust_file(rel):
            continue
        # If ONLY inline `#[cfg(test)]` blocks changed inside a production .rs file, don't require bug-test.
        if status == "M":
            b_src = git_show(args.base, rel, repo_root) or ""
            h_src = git_show(args.head, rel, repo_root) or ""
            if strip_cfg_test_blocks(b_src, wt_mod).strip() == strip_cfg_test_blocks(h_src, wt_mod).strip():
                continue
        prod_changes.append(rel)

    if not prod_changes:
        msg = "No production Rust library/binary code changed (docs/workflows/tests-only PR); skipped."
        print(f"bug-test: {msg}")
        write_summary(args.summary or None, "Bug-Fix Proof Check (`bug-test`)", [msg])
        return 0

    changed_rs = [(st, rel) for st, rel in changed_all if rel.startswith("crates/") and rel.endswith(".rs")]
    test_targets = find_changed_test_functions(args.base, args.head, changed_rs, repo_root, wt_mod)

    if not test_targets:
        msg = (
            f"Production Rust code changed ({len(prod_changes)} file(s), e.g. `{prod_changes[0]}`), "
            f"but no test function was added or updated. Add a regression test that fails on base "
            f"and passes on head, or ask a maintainer to add `{SKIP_LABEL}` if this is a refactor or feature."
        )
        print(f"bug-test: FAILED — {msg}", file=sys.stderr)
        write_summary(args.summary or None, "Bug-Fix Proof Check (`bug-test`)", [msg])
        return 1

    work_tmp = Path(tempfile.mkdtemp(prefix="obs-bug-test-"))
    base_wt = work_tmp / "base"
    base_target_dir = work_tmp / "target-base"
    head_target_dir = Path(os.environ.get("CARGO_TARGET_DIR") or (repo_root / "target"))
    worktree_added = False
    try:
        git(["worktree", "add", "--detach", str(base_wt), args.base], repo_root)
        worktree_added = True

        # Overlay ONLY test files / inline #[cfg(test)] blocks from head onto base.
        for status, rel in changed_rs:
            if status == "D":
                continue
            head_src = git_show(args.head, rel, repo_root)
            if head_src is None:
                continue
            dst = base_wt / rel
            if is_dedicated_test_file(rel):
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(head_src, encoding="utf-8")
            elif dst.is_file():
                base_src = dst.read_text(encoding="utf-8")
                updated = overlay_cfg_test_blocks(base_src, head_src, wt_mod)
                dst.write_text(updated, encoding="utf-8")

        # Also copy any new test fixtures under crates/*/tests/fixtures/
        for status, rel in changed_all:
            if status != "D" and rel.startswith("crates/") and "/tests/fixtures/" in rel:
                src_f = repo_root / rel
                dst_f = base_wt / rel
                if src_f.is_file():
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_f, dst_f)

        proven_bug_tests: list[str] = []
        compile_only_notes: list[str] = []
        head_failures: list[str] = []

        for (crate, target_args), fn_names in sorted(test_targets.items()):
            # 1. Verify all targeted tests PASS on head
            h_rc, h_out, h_err = run_cargo_test_subset(
                repo_root, head_target_dir, crate, target_args, fn_names
            )
            h_passed, h_failed = parse_test_outcomes(h_out)
            if h_rc != 0 or h_failed or not h_passed:
                head_failures.append(
                    f"`{crate} {' '.join(target_args)}`: failed on head (rc={h_rc}, failed={h_failed})"
                )
                continue

            # 2. Run exact same tests against base production code
            b_rc, b_out, b_err = run_cargo_test_subset(
                base_wt, base_target_dir, crate, target_args, fn_names
            )
            b_passed, b_failed = parse_test_outcomes(b_out)
            if b_failed:
                for t in b_failed:
                    if t in h_passed:
                        proven_bug_tests.append(f"`{crate}` :: `{t}` (FAILED on base -> PASSED on head)")
            elif b_rc != 0:
                compile_only_notes.append(
                    f"`{crate} {' '.join(target_args)}` did not compile on base (likely calls a new API added by this PR)."
                )

        if head_failures:
            lines = ["Targeted tests failed on head:"] + [f"- {x}" for x in head_failures]
            print("\n".join(lines), file=sys.stderr)
            write_summary(args.summary or None, "Bug-Fix Proof Check (`bug-test`)", lines)
            return 1

        if proven_bug_tests:
            lines = ["Verified test(s) failing on base and passing on head:"] + [
                f"- {x}" for x in proven_bug_tests
            ]
            print("bug-test: OK\n" + "\n".join(lines))
            write_summary(args.summary or None, "Bug-Fix Proof Check (`bug-test`)", lines)
            return 0

        lines = [
            "No added/changed test compiled and failed on base before passing on head.",
            *([f"- Note: {n}" for n in compile_only_notes]),
            f"If this PR is a new feature, speed-up, or refactor rather than a bug fix, a maintainer can add the `{SKIP_LABEL}` label.",
        ]
        print("bug-test: FAILED\n" + "\n".join(lines), file=sys.stderr)
        write_summary(args.summary or None, "Bug-Fix Proof Check (`bug-test`)", lines)
        return 1
    finally:
        if worktree_added:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(base_wt)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
            )
        shutil.rmtree(work_tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
