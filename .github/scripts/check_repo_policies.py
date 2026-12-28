#!/usr/bin/env python3
"""Verify OpenBoxSync's repository architecture, license, privacy, and security policies.

Runs fast (< 2s) using only the Python standard library and `cargo metadata`.
Never executes any pull-request code.

Checks:
1. Dependency architecture gate: `openboxsync-core` and `openboxsync-daemon`
   normal dependency graphs must never pull GUI/GPU/windowing/libfuse/libdbus/
   OpenSSL crates (preserving the tiny ~13-16 MB headless daemon invariant).
2. AGPL-3.0-or-later license compatibility gate: every resolved crate in
   `Cargo.lock` must declare an AGPL-3.0-compatible SPDX license expression,
   and mandatory project LICENSE / OFL font / README disclaimers must stay intact.
3. Privacy, secret, and workspace hygiene gate: no local-only agent/plan files,
   no editor auto-run hooks, no leaked real tokens/private keys/personal paths.

Exit code 0 on pass, 1 on policy violation, 2 on tool error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_DAEMON_CRATES = {
    "arboard",
    "dbus",
    "dbus-sys",
    "eframe",
    "egui",
    "egui-winit",
    "egui_glow",
    "fuse3",
    "fuser",
    "gdk4",
    "glutin",
    "glutin-winit",
    "gtk",
    "gtk4",
    "libadwaita",
    "libdbus-sys",
    "libfuse",
    "libfuse-sys",
    "openssl",
    "openssl-sys",
    "qt",
    "wayland-client",
    "wayland-sys",
    "wgpu",
    "winit",
    "x11",
    "x11rb",
}

# Permissive and weak/strong copyleft licenses compatible with distributing an
# AGPL-3.0-or-later binary. Any new/unreviewed license fails closed until audited.
AGPL3_COMPATIBLE_TOKENS = {
    "0BSD",
    "AGPL-3.0-or-later",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",  # Boost Software License 1.0 (FSF-approved GPL/AGPL compatible)
    "BlueOak-1.0.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "GPL-3.0-or-later",
    "ISC",
    "LGPL-2.1-or-later",
    "LGPL-3.0-or-later",
    "MIT",
    "MIT-0",
    "MPL-2.0",
    "NCSA",
    "OFL-1.1",
    "Ubuntu-font-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "Zlib",
}

FORBIDDEN_TRACKED_PATHS = (
    "AGENTS.md",
    "CLAUDE.md",
    "PLAN.md",
    "PLAN-archive.md",
    ".claude/",
    ".work/",
    ".devcontainer/",
)

SECRET_PATTERNS = [
    (
        "unencrypted PEM private key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{32,}"),
    ),
    ("GitHub classic PAT/OAuth token", re.compile(r"\bgh[pous]_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Box enterprise app private key block", re.compile(r'"privateKey"\s*:\s*"-----BEGIN')),
]

# Avoid literal forbidden names inside this file's own source by building them dynamically.
FORBIDDEN_INTERNAL_REF_RE = re.compile(
    r"\b(?:"
    + "|".join(
        [
            "AGENTS" + r"\.md",
            "PLAN" + r"\.md",
            "PLAN-archive" + r"\.md",
            r"\.claude/skills/openboxsync-" + "release",
        ]
    )
    + r")\b"
)

SELF_REL = ".github/scripts/check_repo_policies.py"


def spdx_expr_compatible(expr: str) -> bool:
    """Evaluate whether an SPDX expression (supporting OR, AND, `/`, parens)
    has a valid license choice consisting strictly of AGPL-3.0-compatible tokens."""
    text = expr.strip()
    if not text:
        return False
    # Normalize legacy Cargo `/` separator to ` OR `
    text = re.sub(r"\s*/\s*", " OR ", text)
    # Tokenize into (, ), AND, OR, and license identifiers (preserving `WITH ...`)
    raw_tokens = re.findall(r"\(|\)|\bAND\b|\bOR\b|[^()]+", text)
    tokens: list[str] = []
    for tok in raw_tokens:
        t = tok.strip()
        if not t:
            continue
        if t in ("(", ")", "AND", "OR"):
            tokens.append(t)
        else:
            parts = re.split(r"\b(AND|OR)\b", t)
            for p in parts:
                p = p.strip()
                if p:
                    tokens.append(p)

    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        pos += 1
        return tok in AGPL3_COMPATIBLE_TOKENS

    result = parse_or()
    return result and pos == len(tokens)


def check_cargo_dependencies_and_licenses() -> list[str]:
    findings: list[str] = []
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        findings.append(f"cargo metadata --locked failed: {proc.stderr.strip()}")
        return findings

    meta = json.loads(proc.stdout)
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    def walk_normal_deps(root_name: str) -> set[str]:
        root_id = next((p["id"] for p in meta["packages"] if p["name"] == root_name), None)
        if not root_id:
            findings.append(f"workspace crate `{root_name}` not found in cargo metadata")
            return set()
        seen: set[str] = set()
        stack = [root_id]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for dep in nodes[cur]["deps"]:
                kinds = [k.get("kind") for k in dep.get("dep_kinds", [])]
                # Normal runtime dependencies have kind == None
                if any(k is None for k in kinds):
                    stack.append(dep["pkg"])
        return {pkgs[i]["name"] for i in seen}

    for crate in ("openboxsync-core", "openboxsync-daemon"):
        deps = walk_normal_deps(crate)
        bad = sorted(deps & FORBIDDEN_DAEMON_CRATES)
        if bad:
            findings.append(
                f"Architecture gate violation: `{crate}` normal dependency graph pulls forbidden crate(s): {', '.join(bad)}"
            )

    for pkg in meta["packages"]:
        name = pkg["name"]
        ver = pkg["version"]
        lic = (pkg.get("license") or "").strip()
        if not lic:
            findings.append(f"License gate: crate `{name} {ver}` has no SPDX license field")
        elif not spdx_expr_compatible(lic):
            findings.append(
                f"License gate: crate `{name} {ver}` has unapproved/AGPL-3-incompatible license `{lic}`"
            )

    return findings


def check_mandatory_files_and_notices() -> list[str]:
    findings: list[str] = []
    lic_path = Path("LICENSE")
    if not lic_path.is_file() or "GNU AFFERO GENERAL PUBLIC LICENSE" not in lic_path.read_text(
        encoding="utf-8", errors="replace"
    ):
        findings.append("LICENSE file missing or does not contain AGPL-3.0 text")

    font_lic = Path("assets/fonts/OFL-1.1.txt")
    if not font_lic.is_file():
        findings.append("Bundled font license `assets/fonts/OFL-1.1.txt` is missing")

    readme = Path("README.md")
    if not readme.is_file():
        findings.append("README.md is missing")
    else:
        txt = readme.read_text(encoding="utf-8", errors="replace")
        if "not affiliated with" not in txt.lower():
            findings.append("README.md missing mandatory 'Unofficial / not affiliated with Box, Inc.' notice")
        if "without warranty" not in txt.lower():
            findings.append("README.md missing mandatory 'AS IS / without warranty' disclaimer")
    return findings


def check_tracked_hygiene_and_secrets() -> list[str]:
    findings: list[str] = []
    proc = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True)
    tracked = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    for rel in tracked:
        for bad_prefix in FORBIDDEN_TRACKED_PATHS:
            if bad_prefix.endswith("/"):
                if rel.startswith(bad_prefix):
                    findings.append(f"Forbidden local-only/editor directory tracked: `{rel}`")
            elif rel == bad_prefix or rel.endswith("/" + bad_prefix):
                findings.append(f"Forbidden local-only file tracked: `{rel}`")

        p = Path(rel)
        if not p.is_file():
            continue
        # Skip binary files
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")

        # Editor auto-run hook guard (SECURITY.md: "What we will never do")
        if rel.startswith(".vscode/") and "folderOpen" in text:
            findings.append(f"Forbidden editor auto-run hook (`folderOpen`) in `{rel}`")

        if rel == SELF_REL:
            continue

        if FORBIDDEN_INTERNAL_REF_RE.search(text):
            findings.append(f"Tracked file `{rel}` references local-only agent/plan documentation")

        for label, pat in SECRET_PATTERNS:
            if pat.search(text):
                findings.append(f"Potential leaked {label} found in tracked file `{rel}`")

    return findings


def write_summary(summary_path: str | None, findings: list[str]) -> None:
    if not summary_path:
        return
    lines = ["## Repository Policy Guard", ""]
    if not findings:
        lines.append(
            "Passed: zero forbidden daemon dependencies, all crate licenses are AGPL-3.0-or-later compatible, "
            "mandatory disclaimers intact, and zero leaked secrets or forbidden files detected."
        )
    else:
        lines.append(f"Failed with {len(findings)} policy violation(s):")
        lines.append("")
        for item in findings:
            lines.append(f"- {item}")
    Path(summary_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", default="", help="Optional path to GITHUB_STEP_SUMMARY")
    args = parser.parse_args(argv)

    findings: list[str] = []
    findings.extend(check_cargo_dependencies_and_licenses())
    findings.extend(check_mandatory_files_and_notices())
    findings.extend(check_tracked_hygiene_and_secrets())

    write_summary(args.summary or None, findings)

    if not findings:
        print("policy-guard: OK (dependencies, AGPL-3.0 licenses, disclaimers, privacy, and hygiene verified).")
        return 0

    for item in findings:
        print(f"POLICY VIOLATION: {item}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
