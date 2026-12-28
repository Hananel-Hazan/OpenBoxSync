#!/usr/bin/env python3
"""Flag pull requests that weaken OpenBoxSync's Rust test suite or gate scripts.

A change can make CI pass by changing or deleting tests instead of fixing code.
This script inspects only git metadata and source text (it never executes code
from the pull request) and flags:

- a deleted test file under ``crates/*/tests/`` or a deleted ``#[test]`` /
  ``#[tokio::test]`` / ``proptest!`` test function in any ``crates/**/*.rs``;
- a newly added ``#[ignore]`` or ``#[cfg(any())]`` attribute on an existing
  test, or a newly added ``#[cfg(...)]`` gate on a previously unconditional test;
- a modified existing test function with fewer assertions (``assert!``,
  ``assert_eq!``, ``assert_ne!``, ``assert_matches!``, ``prop_assert*!``) or an
  early ``return`` inserted before its first assertion;
- edits to test/packaging/link-gate runners or build hooks (``scripts/run-tests.sh``,
  ``scripts/build-appimage.sh``, ``scripts/build-headless-tarball.sh``,
  ``scripts/build-windows-zip.ps1``, ``Cargo.toml``, ``crates/*/build.rs``).

Each finding needs a maintainer's review, not necessarily a revert (for example,
updating a test or build script for a legitimate refactor is fine when explained
in the PR). The check fails while findings exist unless a maintainer adds the
``tests-changed-ok`` label. Only maintainers can add labels.

Usage:
    python3 .github/scripts/weakened_tests.py --base <sha> --head <sha> \
        [--labels "<comma-separated>"] [--summary "$GITHUB_STEP_SUMMARY"]

Exit code 0 when clean or accepted by label, 1 when findings exist, 2 on error.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ACCEPT_LABEL = "tests-changed-ok"

PROTECTED_GATE_FILES = {
    "Cargo.toml",
    "scripts/run-tests.sh",
    "scripts/build-appimage.sh",
    "scripts/build-headless-tarball.sh",
    "scripts/build-windows-zip.ps1",
}

TEST_ATTR_RE = re.compile(
    r"#\[\s*(?:core::prelude::v1::|std::prelude::v1::)?test\b"
    r"|#\[\s*(?:tokio|async_std|rstest)::test\b"
    r"|#\[\s*test_case\b"
)
IGNORE_ATTR_RE = re.compile(r"#\[\s*ignore\b")
CFG_ANY_EMPTY_RE = re.compile(r"#\[\s*cfg\s*\(\s*any\s*\(\s*\)\s*\)\s*\]")
CFG_ATTR_RE = re.compile(r"#\[\s*cfg\s*\(")
FN_DECL_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b")
ASSERT_RE = re.compile(
    r"\b(?:debug_)?(?:assert|assert_eq|assert_ne|assert_matches|prop_assert|prop_assert_eq|prop_assert_ne)\s*!"
)
EARLY_RETURN_RE = re.compile(r"\breturn\b[^;]*;")
PROPTEST_BLOCK_RE = re.compile(r"\bproptest!\s*\{")


@dataclass(frozen=True)
class TestFnInfo:
    name: str
    ignored: bool
    cfg_count: int
    cfg_any_empty: bool
    assertions: int
    early_return_before_assert: bool


def git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout


def git_show(rev: str, path: str) -> str | None:
    proc = subprocess.run(
        ["git", "show", f"{rev}:{path}"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def strip_comments_and_strings(src: str) -> str:
    """Replace Rust comments and string literals with spaces (preserving newlines)
    so brace matching and regex scans never get fooled by strings or comments."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment (nestable in Rust)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            out.append(" ")
            out.append(" ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append(" ")
                    out.append(" ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append(" ")
                    out.append(" ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        # Raw string literal: r#"..."# or br#"..."#
        if ch in ("r", "b"):
            j = i + 1
            if ch == "b" and j < n and src[j] == "r":
                j += 1
            if (ch == "r" or (ch == "b" and j == i + 2)) and j < n:
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    # Ensure preceding char is not identifier char (e.g. `for"`)
                    if i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"):
                        end_delim = '"' + ("#" * hashes)
                        out.extend(" " * (j + 1 - i))
                        i = j + 1
                        while i < n:
                            if src.startswith(end_delim, i):
                                out.extend(" " * len(end_delim))
                                i += len(end_delim)
                                break
                            out.append("\n" if src[i] == "\n" else " ")
                            i += 1
                        continue
        # Normal string literal
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
                    i += 2
                elif src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        # Char literal (avoid lifetimes like `'a`)
        if ch == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n:
                end_q = src.find("'", i + 2)
                if end_q != -1 and end_q - i <= 10:
                    out.extend(" " * (end_q + 1 - i))
                    i = end_q + 1
                    continue
            elif src[i + 2] == "'":
                out.extend("   ")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def find_matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, len(text)):
        c = text[idx]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return idx
    return len(text) - 1


def extract_tests(src: str) -> dict[str, TestFnInfo]:
    """Extract Rust test functions and their attributes/assertions from source text."""
    clean = strip_comments_and_strings(src)
    tests: dict[str, TestFnInfo] = {}
    lines = clean.splitlines(keepends=True)
    line_offsets: list[int] = []
    pos = 0
    for ln in lines:
        line_offsets.append(pos)
        pos += len(ln)

    idx = 0
    total_lines = len(lines)
    while idx < total_lines:
        stripped = lines[idx].strip()
        if stripped.startswith("#["):
            attr_start = idx
            attr_lines: list[str] = []
            bracket_depth = 0
            while idx < total_lines:
                s = lines[idx].strip()
                if not s and bracket_depth == 0:
                    idx += 1
                    continue
                if bracket_depth == 0 and not s.startswith("#["):
                    break
                attr_lines.append(lines[idx])
                bracket_depth += lines[idx].count("[") - lines[idx].count("]")
                idx += 1
            attr_text = "".join(attr_lines)
            if TEST_ATTR_RE.search(attr_text):
                # Find the `fn <name>` declaration immediately following attributes.
                decl_start = idx
                decl_text = ""
                open_brace_abs = -1
                scan = decl_start
                while scan < total_lines and scan < decl_start + 15:
                    decl_text += lines[scan]
                    brace_pos = lines[scan].find("{")
                    if brace_pos != -1:
                        open_brace_abs = line_offsets[scan] + brace_pos
                        break
                    scan += 1
                m = FN_DECL_RE.search(decl_text)
                if m and open_brace_abs != -1:
                    fn_name = m.group(1)
                    close_brace_abs = find_matching_brace(clean, open_brace_abs)
                    body = clean[open_brace_abs + 1 : close_brace_abs]
                    asserts = list(ASSERT_RE.finditer(body))
                    early_ret = False
                    if asserts:
                        first_assert_pos = asserts[0].start()
                        prefix = body[:first_assert_pos]
                        # Flag unconditional top-level `return;` before the first assertion.
                        for rm in EARLY_RETURN_RE.finditer(prefix):
                            before = prefix[: rm.start()]
                            if before.count("{") == before.count("}"):
                                early_ret = True
                                break
                    key = fn_name
                    suffix = 2
                    while key in tests:
                        key = f"{fn_name}#{suffix}"
                        suffix += 1
                    tests[key] = TestFnInfo(
                        name=key,
                        ignored=bool(IGNORE_ATTR_RE.search(attr_text)),
                        cfg_count=len(CFG_ATTR_RE.findall(attr_text)),
                        cfg_any_empty=bool(CFG_ANY_EMPTY_RE.search(attr_text)),
                        assertions=len(asserts),
                        early_return_before_assert=early_ret,
                    )
                    # Advance past the test body line
                    while idx < total_lines and line_offsets[idx] <= close_brace_abs:
                        idx += 1
                    continue
            if idx == attr_start:
                idx += 1
            continue
        idx += 1

    # Also capture `proptest! { #[test] fn prop_... }` blocks if any were missed or count total proptest blocks
    for pm in PROPTEST_BLOCK_RE.finditer(clean):
        open_idx = pm.end() - 1
        close_idx = find_matching_brace(clean, open_idx)
        block = clean[open_idx + 1 : close_idx]
        for fm in FN_DECL_RE.finditer(block):
            fn_name = fm.group(1)
            if fn_name not in tests:
                brace_rel = block.find("{", fm.end())
                if brace_rel != -1:
                    end_rel = find_matching_brace(block, brace_rel)
                    body = block[brace_rel + 1 : end_rel]
                    tests[fn_name] = TestFnInfo(
                        name=fn_name,
                        ignored=False,
                        cfg_count=0,
                        cfg_any_empty=False,
                        assertions=len(ASSERT_RE.findall(body)),
                        early_return_before_assert=False,
                    )
    return tests


def compare_rust_file(path: str, base_src: str, head_src: str) -> list[str]:
    findings: list[str] = []
    base_tests = extract_tests(base_src)
    head_tests = extract_tests(head_src)

    for name, b in sorted(base_tests.items()):
        h = head_tests.get(name)
        if h is None:
            findings.append(f"`{path}`: test `{name}` was removed or renamed")
            continue
        if not b.ignored and h.ignored:
            findings.append(f"`{path}`: test `{name}` gained `#[ignore]`")
        if not b.cfg_any_empty and h.cfg_any_empty:
            findings.append(f"`{path}`: test `{name}` gained `#[cfg(any())]`")
        if h.cfg_count > b.cfg_count:
            findings.append(
                f"`{path}`: test `{name}` gained a `#[cfg(...)]` gate ({b.cfg_count} -> {h.cfg_count})"
            )
        if h.assertions < b.assertions:
            findings.append(
                f"`{path}`: test `{name}` has fewer assertions ({b.assertions} -> {h.assertions})"
            )
        if not b.early_return_before_assert and h.early_return_before_assert:
            findings.append(
                f"`{path}`: test `{name}` added an early `return;` before its first assertion"
            )
    return findings


def is_protected_gate_file(path: str) -> bool:
    if path in PROTECTED_GATE_FILES:
        return True
    if path.startswith("crates/") and path.endswith("/build.rs"):
        return True
    if path.startswith("crates/") and "/tests/fixtures/" in path:
        return True
    return False


def analyze_diff(base: str, head: str) -> list[str]:
    findings: list[str] = []
    raw = git("diff", "--name-status", "--no-renames", base, head)
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        status, path = parts[0].strip(), parts[1].strip()

        if is_protected_gate_file(path):
            findings.append(f"`{path}`: test/build/link-gate file modified (`{status}`)")

        if status == "D":
            if path.startswith("crates/") and ("/tests/" in path or path.endswith("_tests.rs")):
                findings.append(f"`{path}`: test file deleted")
            elif path.startswith("crates/") and path.endswith(".rs"):
                base_src = git_show(base, path) or ""
                base_tests = extract_tests(base_src)
                if base_tests:
                    findings.append(
                        f"`{path}`: deleted file contained {len(base_tests)} test(s): "
                        + ", ".join(sorted(base_tests)[:5])
                    )
            continue

        if status == "M" and path.startswith("crates/") and path.endswith(".rs"):
            base_src = git_show(base, path)
            head_src = git_show(head, path)
            if base_src is not None and head_src is not None:
                findings.extend(compare_rust_file(path, base_src, head_src))

    return findings


def write_summary(summary_path: str | None, findings: list[str], accepted: bool) -> None:
    if not summary_path:
        return
    lines = ["## Test Guard (`weakened-tests`)", ""]
    if not findings:
        lines.append("No removed tests, weakened assertions, new skips, or edited gate scripts detected.")
    else:
        if accepted:
            lines.append(
                f"Maintainer override label `{ACCEPT_LABEL}` is present; listing {len(findings)} reviewed item(s):"
            )
        else:
            lines.append(
                f"Found {len(findings)} item(s) that may weaken tests or change build/test gates. "
                f"Explain each change in the PR description; a maintainer can approve by adding the `{ACCEPT_LABEL}` label:"
            )
        lines.append("")
        for item in findings:
            lines.append(f"- {item}")
    Path(summary_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Base commit SHA")
    parser.add_argument("--head", required=True, help="Head commit SHA")
    parser.add_argument("--labels", default="", help="Comma-separated PR label names")
    parser.add_argument("--summary", default="", help="Optional path to GITHUB_STEP_SUMMARY")
    args = parser.parse_args(argv)

    labels = {lbl.strip() for lbl in args.labels.split(",") if lbl.strip()}
    accepted = ACCEPT_LABEL in labels

    try:
        findings = analyze_diff(args.base, args.head)
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: git command failed: {exc.stderr or exc}", file=sys.stderr)
        return 2

    write_summary(args.summary or None, findings, accepted)

    if not findings:
        print("weakened-tests: clean (no removed/weakened tests or gate-script changes).")
        return 0

    for item in findings:
        print(f"FLAG: {item}")

    if accepted:
        print(f"weakened-tests: {len(findings)} finding(s) accepted via `{ACCEPT_LABEL}` label.")
        return 0

    print(
        f"\nweakened-tests: failed with {len(findings)} finding(s). "
        f"Explain each in the PR description; a maintainer can add `{ACCEPT_LABEL}` after review.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
