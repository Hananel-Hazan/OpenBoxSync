#!/usr/bin/env python3
"""Alternating release-mode A/B timing comparison between base and head commits.

Mirrors BindsNET's `bench_ab.py` statistical methodology for OpenBoxSync's Rust
hot paths (`crates/openboxsync-core/examples/merge_gate_bench.rs`):

- Checks out `--base` and `--head` (or `--head-tree` for local uncommitted work)
  into temporary `git worktree` folders cleaned up unconditionally in `finally:`.
- Compiles `merge_gate_bench` in `--release` mode on both sides (if `--base`
  predates `merge_gate_bench.rs`, overlays head's benchmark source onto base so
  both sides always run identical workloads).
- Alternates fresh benchmark processes (`base, head, head, base, ...`) across
  `--rounds` rounds so slow machine/thermal drift affects both sides alike.
- Reports per-workload median seconds, median per-round `head/base` ratio, and
  95% bootstrap confidence interval (2,000 resamples, fixed seed 0).
- Flags `SLOWER` when `median > --threshold` (1.25) and `ci_low > 1.0`.
- With `--fail-above X` (CI uses `2.0`), exits 1 if any workload has
  `median > X` AND `ci_low > 1.5` (a clear, non-noisy slowdown).

Usage:
    python3 .github/scripts/bench_ab.py --base origin/main --head HEAD --out bench-out --fail-above 2.0
    python3 .github/scripts/bench_ab.py --base HEAD --head-tree . --out bench-out
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

BENCH_REL = Path("crates/openboxsync-core/examples/merge_gate_bench.rs")


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-1500:]}"
        )
    return proc.stdout


def bootstrap_ci(ratios: list[float], n_boot: int = 2000, seed: int = 0) -> tuple[float, float]:
    if len(ratios) == 1:
        return ratios[0], ratios[0]
    rng = random.Random(seed)
    n = len(ratios)
    medians = sorted(
        statistics.median(ratios[rng.randrange(n)] for _ in range(n)) for _ in range(n_boot)
    )
    lo = medians[int(0.025 * n_boot)]
    hi = medians[min(n_boot - 1, int(0.975 * n_boot))]
    return lo, hi


def build_bench(tree: Path, target_dir: Path, bench_source: str) -> Path:
    bench_file = tree / BENCH_REL
    if not bench_file.is_file():
        bench_file.parent.mkdir(parents=True, exist_ok=True)
        bench_file.write_text(bench_source, encoding="utf-8")

    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_INCREMENTAL"] = "0"
    run(
        [
            "cargo",
            "build",
            "--release",
            "--package",
            "openboxsync-core",
            "--example",
            "merge_gate_bench",
        ],
        cwd=tree,
        env=env,
    )
    exe = target_dir / "release" / "examples" / ("merge_gate_bench.exe" if os.name == "nt" else "merge_gate_bench")
    if not exe.is_file():
        raise RuntimeError(f"Expected compiled benchmark binary at {exe}")
    return exe


def run_bench_once(exe: Path, min_seconds: float) -> dict[str, float]:
    out = run([str(exe), "--min-seconds", f"{min_seconds:.3f}"])
    data = json.loads(out)
    return {k: float(v["mean_secs"]) for k, v in data["workloads"].items()}


def verdict(med_ratio: float, ci_lo: float, ci_hi: float, threshold: float) -> str:
    if med_ratio > threshold and ci_lo > 1.0:
        return "SLOWER"
    if med_ratio > threshold:
        return "possible slowdown"
    if med_ratio < 1.0 / threshold and ci_hi < 1.0:
        return "faster"
    if med_ratio < 1.0 / threshold:
        return "possible speed-up"
    return "no clear change"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Base git ref/SHA")
    parser.add_argument("--head", default="", help="Head git ref/SHA (mutually exclusive with --head-tree)")
    parser.add_argument("--head-tree", default="", help="Existing local directory for head")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--min-seconds", type=float, default=0.35)
    parser.add_argument("--threshold", type=float, default=1.25)
    parser.add_argument("--fail-above", type=float, default=0.0)
    parser.add_argument("--out", default="bench-out")
    parser.add_argument("--summary", default="")
    args = parser.parse_args(argv)

    if bool(args.head) == bool(args.head_tree):
        print("ERROR: specify exactly one of --head or --head-tree", file=sys.stderr)
        return 2

    repo_root = Path(run(["git", "rev-parse", "--show-toplevel"]).strip())
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    work_tmp = Path(tempfile.mkdtemp(prefix="obs-bench-ab-"))
    base_wt = work_tmp / "base"
    head_wt = work_tmp / "head"
    added_worktrees: list[Path] = []
    try:
        run(["git", "worktree", "add", "--detach", str(base_wt), args.base], cwd=repo_root)
        added_worktrees.append(base_wt)

        if args.head_tree:
            head_dir = Path(args.head_tree).resolve()
        else:
            run(["git", "worktree", "add", "--detach", str(head_wt), args.head], cwd=repo_root)
            added_worktrees.append(head_wt)
            head_dir = head_wt

        head_bench_file = head_dir / BENCH_REL
        if not head_bench_file.is_file():
            raise RuntimeError(f"Missing benchmark source in head: {head_bench_file}")
        bench_source = head_bench_file.read_text(encoding="utf-8")

        base_exe = build_bench(base_wt, work_tmp / "target-base", bench_source)
        head_exe = build_bench(head_dir, work_tmp / "target-head", bench_source)

        base_rounds: dict[str, list[float]] = {}
        head_rounds: dict[str, list[float]] = {}

        # Alternating ABBA order per round to cancel thermal/load drift.
        for r in range(args.rounds):
            order = [("base", base_exe), ("head", head_exe)] if r % 2 == 0 else [("head", head_exe), ("base", base_exe)]
            for side, exe in order:
                sample = run_bench_once(exe, args.min_seconds)
                bucket = base_rounds if side == "base" else head_rounds
                for k, v in sample.items():
                    bucket.setdefault(k, []).append(v)

        workloads = sorted(set(base_rounds.keys()) & set(head_rounds.keys()))
        rows: list[dict[str, object]] = []
        failed_workloads: list[str] = []

        for name in workloads:
            b_vals = base_rounds[name]
            h_vals = head_rounds[name]
            ratios = [h / b for h, b in zip(h_vals, b_vals) if b > 0]
            med_b = statistics.median(b_vals)
            med_h = statistics.median(h_vals)
            med_r = statistics.median(ratios)
            ci_lo, ci_hi = bootstrap_ci(ratios)
            v = verdict(med_r, ci_lo, ci_hi, args.threshold)
            rows.append(
                {
                    "workload": name,
                    "base_median_ms": med_b * 1000.0,
                    "head_median_ms": med_h * 1000.0,
                    "ratio_median": med_r,
                    "ci95_low": ci_lo,
                    "ci95_high": ci_hi,
                    "ratio_min": min(ratios),
                    "ratio_max": max(ratios),
                    "verdict": v,
                }
            )
            if args.fail_above > 0.0 and med_r > args.fail_above and ci_lo > 1.5:
                failed_workloads.append(
                    f"{name}: {med_r:.2f}x (95% CI [{ci_lo:.2f}x, {ci_hi:.2f}x]) > {args.fail_above:.2f}x"
                )

        md_lines = [
            "## Speed Comparison (A/B Release Hot-Path Gate)",
            "",
            f"Base: `{args.base}` vs. Head: `{args.head or args.head_tree}` ({args.rounds} alternating rounds)",
            "",
            "| Workload | Base (ms) | Head (ms) | Head/Base | 95% CI | Verdict |",
            "| :--- | ---: | ---: | ---: | :---: | :--- |",
        ]
        for row in rows:
            md_lines.append(
                f"| `{row['workload']}` | {row['base_median_ms']:.2f} | {row['head_median_ms']:.2f} | "
                f"{row['ratio_median']:.2f}x | [{row['ci95_low']:.2f}x, {row['ci95_high']:.2f}x] | {row['verdict']} |"
            )
        if failed_workloads:
            md_lines.extend(["", "### Failed (clear slowdown)", ""])
            for item in failed_workloads:
                md_lines.append(f"- {item}")

        md_text = "\n".join(md_lines) + "\n"
        (out_dir / "bench_ab.md").write_text(md_text, encoding="utf-8")
        (out_dir / "bench_ab.json").write_text(
            json.dumps(
                {
                    "base": args.base,
                    "head": args.head or args.head_tree,
                    "rounds": args.rounds,
                    "fail_above": args.fail_above,
                    "rows": rows,
                    "failed": failed_workloads,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        if args.summary:
            with Path(args.summary).open("a", encoding="utf-8") as fh:
                fh.write("\n" + md_text)

        print(md_text)
        if failed_workloads:
            return 1
        return 0
    except Exception as exc:
        msg = f"TOOL ERROR in bench_ab.py: {exc}\n"
        print(msg, file=sys.stderr)
        if args.summary:
            with Path(args.summary).open("a", encoding="utf-8") as fh:
                fh.write("\n## Speed Comparison\n\n" + msg)
        return 2
    finally:
        for wt in added_worktrees:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(wt)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
            )
        shutil.rmtree(work_tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
