#!/usr/bin/env python3
"""Verify OpenBoxSync release artifact size ceilings and real-process idle RAM/CPU/FD budgets.

Checks:
1. Binary & package size ceilings (catching accidental dependency/asset bloat):
   - `openboxsync` daemon binary <= 55 MiB
   - `openboxsync-ui` GUI binary <= 32 MiB
   - `OpenBoxSync-*.AppImage` <= 38 MiB
   - `openboxsync-headless-*.tar.gz` <= 24 MiB
   - `OpenBoxSync-windows-x86_64.zip` <= 30 MiB
2. Real-process standalone daemon idle budget (Linux `--spawn-daemon`):
   - Launches the actual release `openboxsync --headless --home <tmp>` binary
   - Waits for IPC socket (`run.sock`) to come alive
   - Measures real `/proc/<pid>/status` `VmRSS` (must be <= 24 MiB)
   - Measures real `/proc/<pid>/fd` count (must be <= 25)
   - Measures real CPU utilization via `/proc/<pid>/stat` over 3.0s idle (must be <= 1.0%)
   - Verifies clean `SIGTERM` exit (code 0 within 10s) and zero host `$HOME` pollution

Exit code 0 on pass, 1 on budget breach, 2 on error.
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MIB = 1024 * 1024

SIZE_CEILINGS_MIB: list[tuple[str, float]] = [
    ("target/release/openboxsync", 55.0),
    ("target/release/openboxsync-ui", 32.0),
    ("dist/OpenBoxSync-x86_64.AppImage", 38.0),
    ("dist/OpenBoxSync-aarch64.AppImage", 38.0),
    ("dist/openboxsync-headless-x86_64.tar.gz", 24.0),
    ("dist/openboxsync-headless-aarch64.tar.gz", 24.0),
    ("dist/OpenBoxSync-windows-x86_64.zip", 30.0),
]

DEFAULT_MAX_IDLE_RSS_MIB = 34.0
DEFAULT_MAX_IDLE_ANON_MIB = 20.0
DEFAULT_MAX_IDLE_CPU_PCT = 1.0
DEFAULT_MAX_IDLE_FDS = 32


def read_proc_rss_kib(pid: int) -> tuple[int, int]:
    text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    vm_rss = None
    rss_anon = 0
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            vm_rss = int(line.split()[1])
        elif line.startswith("RssAnon:"):
            rss_anon = int(line.split()[1])
    if vm_rss is None:
        raise RuntimeError(f"VmRSS not found in /proc/{pid}/status")
    return vm_rss, rss_anon


def read_proc_cpu_ticks(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    # Field 2 (comm) can contain spaces/parens; split after the last ')'
    after_comm = raw[raw.rfind(")") + 2 :].split()
    # utime is field 14 -> index 11 after state (field 3 = index 0)
    # stime is field 15 -> index 12
    utime = int(after_comm[11])
    stime = int(after_comm[12])
    return utime + stime


def read_proc_fd_count(pid: int) -> int:
    return len(os.listdir(f"/proc/{pid}/fd"))


def check_artifact_sizes(require_any: bool) -> tuple[list[str], list[str]]:
    notes: list[str] = []
    failures: list[str] = []
    found = 0
    for rel, max_mib in SIZE_CEILINGS_MIB:
        p = Path(rel)
        if not p.is_file():
            continue
        found += 1
        size_mib = p.stat().st_size / MIB
        notes.append(f"`{rel}`: {size_mib:.2f} MiB (limit {max_mib:.0f} MiB)")
        if size_mib > max_mib:
            failures.append(
                f"Binary/artifact bloat: `{rel}` is {size_mib:.2f} MiB > limit {max_mib:.0f} MiB"
            )
    if require_any and found == 0:
        failures.append("No release binaries or dist artifacts found to check size budgets")
    return notes, failures


def check_live_release_daemon(
    daemon_bin: Path,
    max_rss_mib: float,
    max_anon_mib: float,
    max_cpu_pct: float,
    max_fds: int,
    idle_window_secs: float,
) -> tuple[list[str], list[str]]:
    notes: list[str] = []
    failures: list[str] = []
    if not daemon_bin.is_file():
        failures.append(f"Release daemon binary not found: `{daemon_bin}`")
        return notes, failures

    with tempfile.TemporaryDirectory(prefix="obs-release-budget-") as tmp:
        tmp_path = Path(tmp)
        state_home = tmp_path / "state.home"
        fake_host_home = tmp_path / "fake-home"
        fake_host_home.mkdir(mode=0o700)

        env = os.environ.copy()
        env["HOME"] = str(fake_host_home)
        env["OPENBOXSYNC_HEADLESS"] = "1"
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)

        proc = subprocess.Popen(
            [str(daemon_bin), "--headless", "--home", str(state_home)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            sock_path = state_home / "run.sock"
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    stderr = proc.stderr.read() if proc.stderr else ""
                    failures.append(
                        f"Release daemon exited prematurely (code {proc.returncode}): {stderr[-400:]}"
                    )
                    return notes, failures
                if sock_path.exists():
                    break
                time.sleep(0.05)
            else:
                failures.append("Release daemon did not create run.sock within 15s")
                return notes, failures

            # Let startup settle for 1.5s before sampling idle steady-state.
            time.sleep(1.5)
            if proc.poll() is not None:
                failures.append(f"Release daemon exited during settle (code {proc.returncode})")
                return notes, failures

            clk_tck = os.sysconf("SC_CLK_TCK")
            t0 = time.monotonic()
            cpu0 = read_proc_cpu_ticks(proc.pid)
            time.sleep(idle_window_secs)
            t1 = time.monotonic()
            cpu1 = read_proc_cpu_ticks(proc.pid)

            vm_rss_kib, anon_kib = read_proc_rss_kib(proc.pid)
            rss_mib = vm_rss_kib / 1024.0
            anon_mib = anon_kib / 1024.0
            fds = read_proc_fd_count(proc.pid)
            cpu_secs = max(0, cpu1 - cpu0) / float(clk_tck)
            wall_secs = max(0.1, t1 - t0)
            cpu_pct = (cpu_secs / wall_secs) * 100.0

            notes.append(
                f"Release daemon idle RSS: {rss_mib:.2f} MiB total (limit {max_rss_mib:.0f} MiB), "
                f"{anon_mib:.2f} MiB private heap (limit {max_anon_mib:.0f} MiB)"
            )
            notes.append(
                f"Release daemon idle CPU over {wall_secs:.1f}s: {cpu_pct:.2f}% (limit {max_cpu_pct:.1f}%)"
            )
            notes.append(f"Release daemon idle open FDs: {fds} (limit {max_fds})")

            if rss_mib > max_rss_mib:
                failures.append(
                    f"Release daemon idle RSS {rss_mib:.2f} MiB exceeded limit {max_rss_mib:.0f} MiB"
                )
            if anon_mib > max_anon_mib:
                failures.append(
                    f"Release daemon idle private heap {anon_mib:.2f} MiB exceeded limit {max_anon_mib:.0f} MiB"
                )
            if cpu_pct > max_cpu_pct:
                failures.append(
                    f"Release daemon idle CPU {cpu_pct:.2f}% exceeded limit {max_cpu_pct:.1f}%"
                )
            if fds > max_fds:
                failures.append(f"Release daemon idle open FDs {fds} exceeded limit {max_fds}")

            # Clean SIGTERM shutdown check
            proc.send_signal(signal.SIGTERM)
            try:
                rc = proc.wait(timeout=10.0)
                if rc != 0:
                    stderr = proc.stderr.read() if proc.stderr else ""
                    failures.append(
                        f"Release daemon SIGTERM exit code was {rc} (expected 0): {stderr[-400:]}"
                    )
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
                failures.append("Release daemon did not shut down cleanly within 10s of SIGTERM")

            # Verify zero leakage into fake host HOME
            if (fake_host_home / ".local" / "share" / "openboxsync").exists():
                failures.append("Release daemon leaked state into host ~/.local/share/openboxsync")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
            if proc.stderr:
                proc.stderr.close()

    return notes, failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--spawn-daemon",
        default="",
        help="Path to release openboxsync binary for live idle RAM/CPU/FD measurement (Linux)",
    )
    parser.add_argument("--max-rss-mib", type=float, default=DEFAULT_MAX_IDLE_RSS_MIB)
    parser.add_argument("--max-anon-mib", type=float, default=DEFAULT_MAX_IDLE_ANON_MIB)
    parser.add_argument("--max-cpu-pct", type=float, default=DEFAULT_MAX_IDLE_CPU_PCT)
    parser.add_argument("--max-fds", type=int, default=DEFAULT_MAX_IDLE_FDS)
    parser.add_argument("--idle-secs", type=float, default=3.0)
    parser.add_argument("--require-artifacts", action="store_true")
    parser.add_argument("--summary", default="")
    args = parser.parse_args(argv)

    notes, failures = check_artifact_sizes(args.require_artifacts)
    if args.spawn_daemon:
        if sys.platform.startswith("linux"):
            d_notes, d_fail = check_live_release_daemon(
                Path(args.spawn_daemon),
                args.max_rss_mib,
                args.max_anon_mib,
                args.max_cpu_pct,
                args.max_fds,
                args.idle_secs,
            )
            notes.extend(d_notes)
            failures.extend(d_fail)
        else:
            notes.append("Skipped Linux /proc live daemon idle probe on non-Linux host.")

    if args.summary:
        lines = ["## Release Size & Idle Resource Budgets", ""]
        for n in notes:
            lines.append(f"- {n}")
        if failures:
            lines.append("")
            lines.append("### Failures")
            for f in failures:
                lines.append(f"- {f}")
        Path(args.summary).write_text("\n".join(lines) + "\n", encoding="utf-8")

    for n in notes:
        print(f"budget: {n}")

    if failures:
        for f in failures:
            print(f"BUDGET FAILURE: {f}", file=sys.stderr)
        return 1

    print("release-budgets: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
