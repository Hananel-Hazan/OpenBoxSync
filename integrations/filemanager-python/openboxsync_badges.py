#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# OpenBoxSync File Manager Badges & Context Menu Extension (Nautilus / Nemo / Caja / GIO)
# Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty.

"""Stdlib-only OpenBoxSync Unix-socket badge client, GIO emblem helper, and
GObject extension for GNOME Files (Nautilus 3 & 4), Cinnamon (Nemo), MATE (Caja),
and XFCE (Thunar GIO emblems).
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
import json
import os
import pwd
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import weakref
from typing import Dict, List, Optional, Sequence, Tuple

MAX_IPC_BYTES = 1024 * 1024
MAX_BADGE_QUERY_PATHS = 512
MAX_TRACKED_FILE_REFS = 512
XATTR_STATUS = "user.openboxsync.status"
EMBLEM_PREFIX = "emblem-openboxsync-"
STEADY_CACHE_TTL_SECS = 15.0
SYNCING_CACHE_TTL_SECS = 2.0
OFFLINE_BACKOFF_1_SECS = 5.0
OFFLINE_BACKOFF_2_SECS = 15.0
CONFIG_RECHECK_INTERVAL_SECS = 0.5
ASYNC_COALESCE_DELAY_SECS = 0.03
CLI_ACTION_TIMEOUT_SECS = 120.0

# Cross-desktop icon names verified against Adwaita, Yaru, Mint-Y, MATE, Elementary-Xfce, and Breeze.
ICON_APP = "openboxsync"
ICON_COPY_LINK = "insert-link"
ICON_OPEN_WEB = "go-jump"
ICON_KEEP_OFFLINE = "emblem-openboxsync-offline"
ICON_ONLINE_ONLY = "emblem-openboxsync-online-only"
ICON_UNSYNC = "list-remove"
ICON_REFRESH = "emblem-openboxsync-syncing"

STATUS_TO_EMBLEM: Dict[str, str] = {
    "online_only": "emblem-openboxsync-online-only",
    "offline": "emblem-openboxsync-offline",
    "partial_offline": "emblem-openboxsync-partial-offline",
    "syncing": "emblem-openboxsync-syncing",
    "error": "emblem-openboxsync-error",
}

_RUNTIME_CFG_LOCK = threading.Lock()
_RUNTIME_CFG_CACHE: Dict[str, Tuple[float, float, Dict[str, str]]] = {}


def resolve_real_user_home(override_home: Optional[str] = None) -> str:
    if override_home:
        return override_home
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if pw_dir:
            return pw_dir
    except Exception:
        pass
    return os.path.expanduser("~")


def sanitized_host_env(real_home: Optional[str] = None) -> Dict[str, str]:
    home = resolve_real_user_home(real_home)
    env = dict(os.environ)
    env["HOME"] = home
    for key in ("APPDIR", "APPIMAGE", "OWD", "ARGV0", "LD_LIBRARY_PATH"):
        env.pop(key, None)
    return env


def resolve_runtime_config(
    real_home: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    force_reload: bool = False,
) -> Dict[str, str]:
    use_cache = env is None and not force_reload
    environ = env if env is not None else os.environ
    home = resolve_real_user_home(real_home)
    cfg_path = os.path.join(home, ".config", "openboxsync", "badges.json")

    now_mono = time.monotonic()
    cur_mtime = -1.0
    if use_cache:
        with _RUNTIME_CFG_LOCK:
            cached = _RUNTIME_CFG_CACHE.get(home)
            if cached is not None:
                checked_at, cached_mtime, cached_val = cached
                if (now_mono - checked_at) < CONFIG_RECHECK_INTERVAL_SECS:
                    return dict(cached_val)
                try:
                    cur_mtime = os.path.getmtime(cfg_path)
                except OSError:
                    cur_mtime = -1.0
                if cur_mtime == cached_mtime:
                    _RUNTIME_CFG_CACHE[home] = (now_mono, cached_mtime, cached_val)
                    return dict(cached_val)
    if cur_mtime == -1.0:
        try:
            cur_mtime = os.path.getmtime(cfg_path)
        except OSError:
            cur_mtime = -1.0

    file_cfg: Dict[str, str] = {}
    if cur_mtime >= 0.0:
        try:
            with open(cfg_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                for k, v in loaded.items():
                    if isinstance(v, str) and v.strip():
                        file_cfg[k] = v
                    elif isinstance(v, int) and not isinstance(v, bool):
                        file_cfg[k] = str(v)
        except Exception:
            file_cfg = {}

    socket_path = environ.get("OPENBOXSYNC_SOCKET", "").strip()
    if not socket_path:
        socket_path = file_cfg.get("socket_path", "").strip()
    if not socket_path:
        state_home = (
            environ.get("OPENBOXSYNC_HOME", "").strip()
            or environ.get("BOXSYNC_HOME", "").strip()
            or file_cfg.get("state_root", "").strip()
            or os.path.join(home, ".local", "share", "openboxsync")
        )
        socket_path = os.path.join(state_home, "run.sock")

    exec_path = (
        environ.get("OPENBOXSYNC_BIN", "").strip()
        or file_cfg.get("exec_path", "").strip()
        or "openboxsync"
    )
    resolved = {
        "real_home": home,
        "socket_path": socket_path,
        "exec_path": exec_path,
        "state_root": file_cfg.get("state_root", "").strip(),
        "badge_epoch": file_cfg.get("badge_epoch", "0").strip() or "0",
    }
    if env is None:
        with _RUNTIME_CFG_LOCK:
            _RUNTIME_CFG_CACHE[home] = (now_mono, cur_mtime, dict(resolved))
    return resolved


def status_to_emblem(status: Optional[str]) -> Optional[str]:
    if not status:
        return None
    return STATUS_TO_EMBLEM.get(status.strip().lower())


def send_ipc_request_detailed(
    socket_path: str,
    request_obj: Dict[str, object],
    timeout: float = 0.5,
) -> Tuple[Optional[Dict[str, object]], Optional[str]]:
    if not socket_path or not os.path.exists(socket_path):
        return None, "offline"
    raw_req = (json.dumps(request_obj, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(socket_path)
            sock.sendall(raw_req)
            chunks: List[bytes] = []
            total = 0
            while total <= MAX_IPC_BYTES:
                part = sock.recv(16384)
                if not part:
                    break
                nl_idx = part.find(b"\n")
                if nl_idx != -1:
                    chunks.append(part[:nl_idx])
                    break
                chunks.append(part)
                total += len(part)
            if not chunks:
                return None, "eof"
            decoded = json.loads(b"".join(chunks).decode("utf-8"))
            if isinstance(decoded, dict):
                return decoded, None
            return None, "invalid"
    except (socket.timeout, TimeoutError):
        return None, "timeout"
    except Exception:
        return None, "offline"


def send_ipc_request(
    socket_path: str,
    request_obj: Dict[str, object],
    timeout: float = 0.5,
) -> Optional[Dict[str, object]]:
    resp, _ = send_ipc_request_detailed(socket_path, request_obj, timeout=timeout)
    return resp


def _describe_ipc_failure(err_kind: Optional[str]) -> str:
    if err_kind == "timeout":
        return "OpenBoxSync is still working on this request; check progress in the system tray"
    return "OpenBoxSync daemon is not running"


def _read_xattr_fallback(path: str) -> Optional[Dict[str, object]]:
    getxattr = getattr(os, "getxattr", None)
    if getxattr is None:
        return None
    try:
        raw_status = getxattr(path, XATTR_STATUS, follow_symlinks=False)
        status = raw_status.decode("utf-8", errors="ignore").strip()
        if not status:
            return None
        pinned = False
        try:
            raw_pin = getxattr(path, "user.openboxsync.pin", follow_symlinks=False)
            pinned = raw_pin.decode("utf-8", errors="ignore").strip() in ("1", "true")
        except Exception:
            pinned = False
        return {
            "path": path,
            "status": status,
            "pinned": pinned,
            "sync_mode": "online_only",
            "is_dir": os.path.isdir(path),
        }
    except Exception:
        return None


def query_path_badges_with_status(
    socket_path: str,
    paths: Sequence[str],
    timeout: float = 0.5,
) -> Tuple[Dict[str, Dict[str, object]], bool]:
    """Queries badge statuses over IPC, returning `(items_by_path, ipc_ok)`.

    When `ipc_ok` is `False` (daemon offline, socket timeout, or `daemon_busy`),
    callers MUST NOT negative-cache missing paths as `"untracked"` for 15s.
    """
    clean_paths = [os.path.normpath(p) for p in paths if p]
    if not clean_paths:
        return {}, True

    out: Dict[str, Dict[str, object]] = {}
    all_ok = True
    for start in range(0, len(clean_paths), MAX_BADGE_QUERY_PATHS):
        chunk = clean_paths[start : start + MAX_BADGE_QUERY_PATHS]
        resp = send_ipc_request(
            socket_path,
            {"op": "query_path_badges", "paths": chunk},
            timeout=timeout,
        )
        if (
            resp
            and resp.get("status") == "ok"
            and resp.get("kind") == "path_badges"
            and isinstance(resp.get("data"), list)
        ):
            for item in resp["data"]:
                if isinstance(item, dict) and isinstance(item.get("path"), str):
                    norm = os.path.normpath(item["path"])
                    out[norm] = item
                    out[item["path"]] = item
        else:
            all_ok = False
            break

    if all_ok:
        return out, True

    for path in clean_paths:
        if path in out:
            continue
        fb = _read_xattr_fallback(path)
        if fb is not None:
            out[path] = fb
    return out, False


def query_path_badges(
    socket_path: str,
    paths: Sequence[str],
    timeout: float = 0.5,
) -> Dict[str, Dict[str, object]]:
    out, _ = query_path_badges_with_status(socket_path, paths, timeout=timeout)
    return out


def set_path_pinned(
    socket_path: str,
    path: str,
    pinned: bool,
    timeout: float = 15.0,
) -> Tuple[bool, str, Optional[Dict[str, object]]]:
    resp, err_kind = send_ipc_request_detailed(
        socket_path,
        {"op": "set_path_pinned", "path": os.path.normpath(path), "pinned": bool(pinned)},
        timeout=timeout,
    )
    if not resp:
        return False, _describe_ipc_failure(err_kind), None
    if resp.get("status") == "ok" and resp.get("kind") == "path_pin_updated":
        data = resp.get("data")
        if isinstance(data, dict):
            msg = str(data.get("message") or "Updated pin state")
            entry = data.get("entry") if isinstance(data.get("entry"), dict) else None
            return True, msg, entry
    err_msg = str(resp.get("message") or "Failed updating pin state")
    return False, err_msg, None


def _notify_desktop(title: str, body: str, is_error: bool = False) -> None:
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    try:
        subprocess.run(
            [
                "notify-send",
                "-a",
                "OpenBoxSync",
                "-i",
                ICON_APP,
                "-u",
                "normal" if is_error else "low",
                title,
                body,
            ],
            env=sanitized_host_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
        )
    except Exception:
        pass


class BadgeCache:
    """Bounded LRU/TTL cache with negative caching so folder scrolling avoids repeat IPC."""

    def __init__(
        self,
        max_entries: int = 8192,
        ttl_secs: float = STEADY_CACHE_TTL_SECS,
        syncing_ttl_secs: float = SYNCING_CACHE_TTL_SECS,
    ) -> None:
        self._max_entries = max(64, max_entries)
        self._ttl_secs = max(0.1, ttl_secs)
        self._syncing_ttl_secs = max(0.1, min(self._ttl_secs, syncing_ttl_secs))
        self._lock = threading.Lock()
        self._entries: "OrderedDict[str, Tuple[float, Dict[str, object]]]" = OrderedDict()

    def get(self, path: str) -> Optional[Dict[str, object]]:
        norm = os.path.normpath(path)
        now = time.monotonic()
        with self._lock:
            hit = self._entries.get(norm)
            if hit is None:
                return None
            expires_at, data = hit
            if now >= expires_at:
                self._entries.pop(norm, None)
                return None
            self._entries.move_to_end(norm)
            return data

    def put_many(
        self,
        items: Dict[str, Dict[str, object]],
        requested_paths: Optional[Sequence[str]] = None,
    ) -> None:
        now = time.monotonic()
        steady_exp = now + self._ttl_secs
        syncing_exp = now + self._syncing_ttl_secs
        with self._lock:
            for raw_path, data in items.items():
                norm = os.path.normpath(raw_path)
                is_syncing = str(data.get("status", "")).strip().lower() == "syncing"
                exp = syncing_exp if is_syncing else steady_exp
                self._entries[norm] = (exp, data)
                self._entries.move_to_end(norm)
            if requested_paths:
                for req_path in requested_paths:
                    if not req_path:
                        continue
                    norm_req = os.path.normpath(req_path)
                    if norm_req not in self._entries or self._entries[norm_req][0] <= now:
                        self._entries[norm_req] = (
                            steady_exp,
                            {"path": norm_req, "status": "untracked", "pinned": False},
                        )
                        self._entries.move_to_end(norm_req)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear_stale_syncing(self, paths: Sequence[str]) -> List[str]:
        """Clears cached `'syncing'` entries when the daemon is offline so spinning icons never freeze."""
        cleared: List[str] = []
        with self._lock:
            for raw_path in paths:
                norm = os.path.normpath(raw_path)
                hit = self._entries.get(norm)
                if hit is None:
                    continue
                _, data = hit
                if str(data.get("status", "")).strip().lower() == "syncing":
                    self._entries.pop(norm, None)
                    cleared.append(norm)
        return cleared

    def invalidate(self, path: Optional[str] = None) -> None:
        with self._lock:
            if path is None:
                self._entries.clear()
            else:
                norm = os.path.normpath(path)
                self._entries.pop(norm, None)
                prefix = norm.rstrip(os.sep) + os.sep
                descendants = [k for k in self._entries if k.startswith(prefix)]
                for child_key in descendants:
                    self._entries.pop(child_key, None)
                parent = os.path.dirname(norm)
                while parent and parent != norm:
                    self._entries.pop(parent, None)
                    nxt = os.path.dirname(parent)
                    if nxt == parent:
                        break
                    parent = nxt


def _should_use_inprocess_gio(gio_bin: str, env: Dict[str, str]) -> bool:
    if gio_bin != "gio":
        return False
    # If a custom/mock `gio` executable is shadowed ahead of standard system dirs in PATH,
    # honor it rather than bypassing it with in-process `gi.repository.Gio`.
    for entry in env.get("PATH", "").split(os.pathsep):
        if not entry:
            continue
        candidate = os.path.join(entry, "gio")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return os.path.normpath(entry) in ("/usr/bin", "/bin", "/usr/local/bin")
    return True


def _load_inprocess_gio():
    """Returns `gi.repository.Gio` when available for zero-fork GVFS emblem updates."""
    try:
        import gi  # type: ignore

        try:
            gi.require_version("Gio", "2.0")
        except Exception:
            pass
        from gi.repository import Gio  # type: ignore

        return Gio
    except Exception:
        return None


def _read_existing_gio_emblems_inprocess(gio_mod: object, path: str) -> Optional[List[str]]:
    try:
        gfile = gio_mod.File.new_for_path(path)  # type: ignore[attr-defined]
        info = gfile.query_info(
            "metadata::emblems",
            gio_mod.FileQueryInfoFlags.NONE,  # type: ignore[attr-defined]
            None,
        )
        raw = info.get_attribute_stringv("metadata::emblems")
        return [str(e) for e in raw] if raw else []
    except Exception:
        return None


def _write_gio_emblems_inprocess(
    gio_mod: object,
    path: str,
    desired: List[str],
) -> Optional[bool]:
    try:
        gfile = gio_mod.File.new_for_path(path)  # type: ignore[attr-defined]
        if desired:
            info = gio_mod.FileInfo.new()  # type: ignore[attr-defined]
            info.set_attribute_stringv("metadata::emblems", desired)
            gfile.set_attributes_from_info(
                info,
                gio_mod.FileQueryInfoFlags.NONE,  # type: ignore[attr-defined]
                None,
            )
        else:
            gfile.set_attribute(
                "metadata::emblems",
                gio_mod.FileAttributeType.INVALID,  # type: ignore[attr-defined]
                None,
                gio_mod.FileQueryInfoFlags.NONE,  # type: ignore[attr-defined]
                None,
            )
        return True
    except Exception:
        return None


def _read_existing_gio_emblems(
    path: str,
    gio_bin: str,
    env: Dict[str, str],
) -> List[str]:
    try:
        res = subprocess.run(
            [gio_bin, "info", "-a", "metadata::emblems", path],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
            check=False,
        )
        if res.returncode != 0 or not res.stdout:
            return []
        for line in res.stdout.splitlines():
            if "metadata::emblems:" in line:
                _, rhs = line.split("metadata::emblems:", 1)
                rhs = rhs.strip()
                if rhs.startswith("[") and rhs.endswith("]"):
                    inner = rhs[1:-1].strip()
                    if not inner:
                        return []
                    return [
                        tok.strip().strip("'\"")
                        for tok in inner.split(",")
                        if tok.strip().strip("'\"")
                    ]
                if rhs:
                    return [rhs.strip("'\"")]
    except Exception:
        pass
    return []


def _collect_gio_target_paths(
    paths: Sequence[str],
    recursive: bool = False,
    max_paths: int = MAX_BADGE_QUERY_PATHS,
) -> List[str]:
    target_paths: List[str] = []
    seen = set()

    def _add(p: str) -> bool:
        if len(target_paths) >= max_paths:
            return False
        norm = os.path.normpath(p)
        if norm in seen or not os.path.exists(norm):
            return True
        seen.add(norm)
        target_paths.append(norm)
        return True

    for raw in paths:
        norm = os.path.normpath(raw)
        if not os.path.exists(norm):
            continue
        if not _add(norm):
            break
        if os.path.isdir(norm):
            if recursive:
                for dirpath, dirnames, filenames in os.walk(norm):
                    dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                    for d in dirnames:
                        if not _add(os.path.join(dirpath, d)):
                            return target_paths
                    for f in filenames:
                        if not f.startswith("."):
                            if not _add(os.path.join(dirpath, f)):
                                return target_paths
            else:
                try:
                    for child in os.listdir(norm):
                        if not child.startswith("."):
                            if not _add(os.path.join(norm, child)):
                                return target_paths
                except OSError:
                    pass
    return target_paths


def apply_gio_emblems(
    paths: Sequence[str],
    socket_path: Optional[str] = None,
    gio_bin: str = "gio",
    real_home: Optional[str] = None,
) -> int:
    cfg = resolve_runtime_config(real_home=real_home)
    sock = socket_path or cfg["socket_path"]
    target_paths = _collect_gio_target_paths(paths, recursive=False, max_paths=MAX_BADGE_QUERY_PATHS)
    if not target_paths:
        return 0

    badges, ipc_ok = query_path_badges_with_status(sock, target_paths, timeout=1.0)
    env = sanitized_host_env(cfg["real_home"])
    gio_mod = _load_inprocess_gio() if _should_use_inprocess_gio(gio_bin, env) else None
    updated = 0
    for p in target_paths:
        norm_p = os.path.normpath(p)
        info = badges.get(norm_p)
        if not ipc_ok and info is None:
            # Daemon is offline/busy and path has no xattr fallback: preserve existing GIO emblems intact.
            continue
        emblem = status_to_emblem(str(info.get("status", "")) if info else None)
        existing = (
            _read_existing_gio_emblems_inprocess(gio_mod, p)
            if gio_mod is not None
            else None
        )
        if existing is None:
            existing = _read_existing_gio_emblems(p, gio_bin, env)
        user_emblems = [e for e in existing if not e.startswith(EMBLEM_PREFIX)]
        desired = ([emblem] if emblem else []) + user_emblems
        if desired == existing:
            continue

        if gio_mod is not None:
            inproc_ok = _write_gio_emblems_inprocess(gio_mod, p, desired)
            if inproc_ok is True:
                updated += 1
                continue

        try:
            if desired:
                res = subprocess.run(
                    [gio_bin, "set", "-t", "stringv", p, "metadata::emblems", *desired],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                )
            else:
                res = subprocess.run(
                    [gio_bin, "set", "-t", "unset", p, "metadata::emblems"],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                )
            if res.returncode == 0:
                updated += 1
        except Exception:
            continue
    return updated


def clear_gio_emblems(
    paths: Sequence[str],
    gio_bin: str = "gio",
    real_home: Optional[str] = None,
    recursive: bool = False,
) -> int:
    env = sanitized_host_env(real_home)
    gio_mod = _load_inprocess_gio() if _should_use_inprocess_gio(gio_bin, env) else None
    target_paths = (
        _collect_gio_target_paths(paths, recursive=True, max_paths=2048)
        if recursive
        else [os.path.normpath(p) for p in paths if p and os.path.exists(os.path.normpath(p))]
    )
    cleared = 0
    for norm in target_paths:
        existing = (
            _read_existing_gio_emblems_inprocess(gio_mod, norm)
            if gio_mod is not None
            else None
        )
        if existing is None:
            existing = _read_existing_gio_emblems(norm, gio_bin, env)
        has_obs = any(e.startswith(EMBLEM_PREFIX) for e in existing)
        if recursive and not has_obs:
            continue
        user_emblems = [e for e in existing if not e.startswith(EMBLEM_PREFIX)]
        if not has_obs and user_emblems:
            continue

        if gio_mod is not None:
            inproc_ok = _write_gio_emblems_inprocess(gio_mod, norm, user_emblems)
            if inproc_ok is True:
                cleared += 1
                continue

        try:
            if user_emblems:
                res = subprocess.run(
                    [gio_bin, "set", "-t", "stringv", norm, "metadata::emblems", *user_emblems],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                )
            else:
                res = subprocess.run(
                    [gio_bin, "set", "-t", "unset", norm, "metadata::emblems"],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3.0,
                    check=False,
                )
            if res.returncode == 0:
                cleared += 1
        except Exception:
            continue
    return cleared


def _uri_to_local_path(uri: str) -> Optional[str]:
    if not uri or not uri.startswith("file://"):
        return None
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme != "file":
        return None
    if parsed.netloc not in ("", "localhost"):
        return None
    return urllib.parse.unquote(parsed.path)


def _extract_first_error_line(stderr_text: Optional[str], max_len: int = 200) -> Optional[str]:
    if not stderr_text:
        return None
    for line in stderr_text.splitlines():
        cleaned = line.strip()
        if cleaned:
            return cleaned[:max_len]
    return None


def _build_cli_base_argv(cfg: Dict[str, str]) -> List[str]:
    exe = cfg.get("exec_path", "").strip() or "openboxsync"
    state_root = cfg.get("state_root", "").strip()
    real_home = cfg.get("real_home", "").strip()
    default_state = os.path.join(real_home, ".local", "share", "openboxsync") if real_home else ""
    portable_state = exe + ".home"
    argv = [exe]
    if state_root and state_root != default_state and state_root != portable_state:
        argv.extend(["--home", state_root])
    return argv


def _has_native_nemo_actions(real_home: Optional[str] = None) -> bool:
    home = resolve_real_user_home(real_home)
    actions_dir = os.path.join(home, ".local", "share", "nemo", "actions")
    try:
        for name in os.listdir(actions_dir):
            if name.startswith("openboxsync-") and name.endswith(".nemo_action"):
                return True
    except OSError:
        return False
    return False


def _detect_gi_filemanager_module():
    if __name__ == "__main__":
        return None, None, ""

    try:
        import gi  # type: ignore
        from gi.repository import GObject  # type: ignore
    except Exception:
        return None, None, ""

    mod_path = (__file__ or "").lower()
    if "nemo-python" in mod_path:
        order = ("Nemo",)
    elif "caja-python" in mod_path:
        order = ("Caja",)
    elif "nautilus-python" in mod_path:
        order = ("Nautilus",)
    else:
        order = ("Nautilus", "Nemo", "Caja")

    # Prefer a GI file-manager module already loaded by the host extension loader (`nautilus-python`
    # / `nemo-python` / `caja-python`) to avoid version mismatch errors across Nautilus 3 & 4.
    for name in order:
        preloaded = sys.modules.get(f"gi.repository.{name}")
        if preloaded is not None:
            return GObject, preloaded, name

    for name in order:
        for ver in ("4.0", "3.0", "2.0", None):
            try:
                if ver is not None:
                    gi.require_version(name, ver)
                fm_mod = getattr(__import__("gi.repository", fromlist=[name]), name)
                return GObject, fm_mod, name
            except Exception:
                continue
    return None, None, ""


_GOBJECT, _FM, _FM_NAME = _detect_gi_filemanager_module()

if _GOBJECT is not None and _FM is not None:
    try:
        from gi.repository import GLib as _GLIB  # type: ignore
    except Exception:
        _GLIB = None
    _GIO = _load_inprocess_gio()

    _CACHE = BadgeCache()
    _INVOKE_UPDATE_COMPLETE = getattr(
        _FM, "info_provider_update_complete_invoke", None
    ) or getattr(getattr(_FM, "InfoProvider", None), "update_complete_invoke", None)
    _SUPPORTS_ASYNC_INFO = (
        _GLIB is not None
        and hasattr(_FM, "OperationResult")
        and callable(_INVOKE_UPDATE_COMPLETE)
    )
    _SYNCING_REFS: Dict[str, Tuple[object, int]] = {}
    _VISIBLE_ROOT_REFS: "OrderedDict[str, object]" = OrderedDict()
    _SYNCING_TIMER_ACTIVE = False
    _SYNCING_OFFLINE_STREAK = 0
    _BADGE_EPOCH_LOCK = threading.Lock()
    _LAST_BADGE_EPOCH: Optional[str] = None
    _LAST_VISIBLE_BADGE_EPOCH: Optional[str] = None
    _EPOCH_DEBOUNCE_ID: Optional[int] = None
    _BADGES_CFG_MONITOR = None

    def _safe_path_exists(path: str) -> bool:
        try:
            return os.path.exists(path)
        except OSError:
            return False

    class _PathExistenceWorker:
        """Runs blocking `os.path.exists()` probes off the GTK main thread."""

        def __init__(self) -> None:
            self._cond = threading.Condition()
            self._queue: List[Tuple[str, List[str], object, object]] = []
            self._started = False

        def submit(
            self,
            kind: str,
            paths: Sequence[str],
            glib_mod: object,
            callback: object,
        ) -> None:
            path_list = list(paths)
            with self._cond:
                replaced = False
                for idx, (existing_kind, _, _, _) in enumerate(self._queue):
                    if existing_kind == kind:
                        self._queue[idx] = (kind, path_list, glib_mod, callback)
                        replaced = True
                        break
                if not replaced:
                    self._queue.append((kind, path_list, glib_mod, callback))
                if not self._started:
                    self._started = True
                    threading.Thread(
                        target=self._run_loop,
                        name="openboxsync-fm-probe",
                        daemon=True,
                    ).start()
                self._cond.notify()

        def _run_loop(self) -> None:
            while True:
                with self._cond:
                    while not self._queue:
                        self._cond.wait()
                    _kind, paths, glib_mod, callback = self._queue.pop(0)
                existing: set = set()
                try:
                    for p in paths:
                        if _safe_path_exists(p):
                            existing.add(p)
                except Exception:
                    pass
                try:
                    glib_mod.idle_add(callback, existing)  # type: ignore[attr-defined]
                except Exception:
                    pass

    _PATH_PROBE_WORKER = _PathExistenceWorker()

    def _check_paths_exist_async(
        kind: str,
        paths: Sequence[str],
        on_main_thread: object,
    ) -> None:
        glib_mod = _GLIB
        if glib_mod is None:
            existing = {p for p in paths if _safe_path_exists(p)}
            on_main_thread(existing)  # type: ignore[operator]
            return
        _PATH_PROBE_WORKER.submit(kind, paths, glib_mod, on_main_thread)

    def _make_file_ref(file_info: object) -> object:
        try:
            return weakref.ref(file_info)
        except TypeError:
            return lambda: file_info

    def _is_file_info_alive(fobj: Optional[object]) -> bool:
        if fobj is None:
            return False
        if hasattr(fobj, "is_gone"):
            try:
                if bool(fobj.is_gone()):  # type: ignore[attr-defined]
                    return False
            except Exception:
                pass
        return True

    def _remember_visible_root_ref(norm_path: str, file_info: object) -> None:
        _VISIBLE_ROOT_REFS[norm_path] = _make_file_ref(file_info)
        _VISIBLE_ROOT_REFS.move_to_end(norm_path)
        while len(_VISIBLE_ROOT_REFS) > MAX_TRACKED_FILE_REFS:
            _VISIBLE_ROOT_REFS.popitem(last=False)

    def _invalidate_tracked_visible_refs() -> None:
        dead: List[str] = []
        candidates: List[Tuple[str, object]] = []
        for norm_path, ref in list(_VISIBLE_ROOT_REFS.items()):
            fobj = ref() if callable(ref) else None
            if not _is_file_info_alive(fobj):
                dead.append(norm_path)
                continue
            candidates.append((norm_path, ref))
        for k in dead:
            _VISIBLE_ROOT_REFS.pop(k, None)
        if not candidates:
            return

        def _finish_invalidate(existing_paths: set) -> bool:
            to_refresh: List[object] = []
            for norm_path, orig_ref in candidates:
                cur_ref = _VISIBLE_ROOT_REFS.get(norm_path)
                if norm_path not in existing_paths:
                    if cur_ref is orig_ref:
                        _VISIBLE_ROOT_REFS.pop(norm_path, None)
                    continue
                fobj = orig_ref() if callable(orig_ref) else None
                if not _is_file_info_alive(fobj):
                    if cur_ref is orig_ref:
                        _VISIBLE_ROOT_REFS.pop(norm_path, None)
                    continue
                to_refresh.append(fobj)
            for fobj in to_refresh:
                try:
                    fobj.invalidate_extension_info()  # type: ignore[attr-defined]
                except Exception:
                    pass
            return False

        _check_paths_exist_async("visible", [p for p, _ in candidates], _finish_invalidate)

    def _handle_badge_epoch_change(
        cfg: Dict[str, str], invalidate_visible: bool = False
    ) -> bool:
        global _LAST_BADGE_EPOCH, _LAST_VISIBLE_BADGE_EPOCH
        ep = str(cfg.get("badge_epoch", "0") or "0")
        cache_changed = False
        visible_changed = False
        with _BADGE_EPOCH_LOCK:
            if _LAST_BADGE_EPOCH is None:
                _LAST_BADGE_EPOCH = ep
                if _LAST_VISIBLE_BADGE_EPOCH is None:
                    _LAST_VISIBLE_BADGE_EPOCH = ep
                return False
            if ep != _LAST_BADGE_EPOCH:
                _LAST_BADGE_EPOCH = ep
                cache_changed = True
            if invalidate_visible and _LAST_VISIBLE_BADGE_EPOCH != ep:
                _LAST_VISIBLE_BADGE_EPOCH = ep
                visible_changed = True
            if cache_changed or visible_changed:
                _CACHE.invalidate(None)
        if visible_changed:
            _invalidate_tracked_visible_refs()
        return cache_changed or visible_changed

    def _sync_cache_epoch(cfg: Dict[str, str]) -> str:
        _handle_badge_epoch_change(cfg, invalidate_visible=False)
        with _BADGE_EPOCH_LOCK:
            return _LAST_BADGE_EPOCH if _LAST_BADGE_EPOCH is not None else "0"

    def _is_cache_epoch_current(expected_epoch: str) -> bool:
        with _BADGE_EPOCH_LOCK:
            current = _LAST_BADGE_EPOCH if _LAST_BADGE_EPOCH is not None else "0"
            return current == expected_epoch

    def _on_badges_config_changed(*_args) -> None:
        global _EPOCH_DEBOUNCE_ID
        if _GLIB is None:
            cfg = resolve_runtime_config(force_reload=True)
            _handle_badge_epoch_change(cfg, invalidate_visible=True)
            return

        def _flush_epoch() -> bool:
            global _EPOCH_DEBOUNCE_ID
            _EPOCH_DEBOUNCE_ID = None
            cfg = resolve_runtime_config(force_reload=True)
            _handle_badge_epoch_change(cfg, invalidate_visible=True)
            return False

        if _EPOCH_DEBOUNCE_ID is not None:
            try:
                _GLIB.source_remove(_EPOCH_DEBOUNCE_ID)
            except Exception:
                pass
        _EPOCH_DEBOUNCE_ID = _GLIB.timeout_add(50, _flush_epoch)

    def _start_badges_config_monitor() -> None:
        """Watches `~/.config/openboxsync/badges.json` via GLib's event-driven Gio.FileMonitor
        so pin/unpin/sync/CLI/UI updates refresh visible emblems instantly with 0% idle CPU.
        """
        global _BADGES_CFG_MONITOR
        if _BADGES_CFG_MONITOR is not None or _GIO is None:
            return
        try:
            home = resolve_real_user_home()
            cfg_path = os.path.join(home, ".config", "openboxsync", "badges.json")
            gfile = _GIO.File.new_for_path(cfg_path)
            monitor = gfile.monitor_file(_GIO.FileMonitorFlags.NONE, None)
            monitor.connect("changed", _on_badges_config_changed)
            _BADGES_CFG_MONITOR = monitor
        except Exception:
            _BADGES_CFG_MONITOR = None

    def _invalidate_file_info_on_main_loop(fobj: object) -> None:
        def _do_invalidate(target: object) -> bool:
            try:
                target.invalidate_extension_info()  # type: ignore[attr-defined]
            except Exception:
                pass
            return False

        if _GLIB is not None:
            _GLIB.idle_add(_do_invalidate, fobj)
        else:
            _do_invalidate(fobj)

    def _schedule_syncing_poll_timer() -> None:
        global _SYNCING_TIMER_ACTIVE
        if _GLIB is None or _SYNCING_TIMER_ACTIVE or not _SYNCING_REFS:
            return
        if _SYNCING_OFFLINE_STREAK >= 3:
            delay_secs = int(OFFLINE_BACKOFF_2_SECS)
        elif _SYNCING_OFFLINE_STREAK >= 1:
            delay_secs = int(OFFLINE_BACKOFF_1_SECS)
        else:
            delay_secs = max(1, int(SYNCING_CACHE_TTL_SECS))
        _SYNCING_TIMER_ACTIVE = True
        _GLIB.timeout_add_seconds(delay_secs, _poll_syncing_refs)

    def _track_syncing_file_info(norm_path: str, file_info: object) -> None:
        if _GLIB is None:
            return
        ref_obj = _make_file_ref(file_info)
        existing = _SYNCING_REFS.get(norm_path)
        prev_polls = existing[1] if existing is not None else 0
        _SYNCING_REFS[norm_path] = (ref_obj, prev_polls)
        _schedule_syncing_poll_timer()

    def _poll_syncing_refs() -> bool:
        global _SYNCING_TIMER_ACTIVE
        if not _SYNCING_REFS:
            _SYNCING_TIMER_ACTIVE = False
            return False

        dead_now: List[str] = []
        candidates: List[Tuple[str, object]] = []
        for norm_path, (ref, polls) in list(_SYNCING_REFS.items()):
            fobj = ref() if callable(ref) else None
            if not _is_file_info_alive(fobj) or polls >= 180:
                dead_now.append(norm_path)
                continue
            cached = _CACHE.get(norm_path)
            if cached is not None and str(cached.get("status", "")).strip().lower() != "syncing":
                dead_now.append(norm_path)
                continue
            candidates.append((norm_path, ref))

        for k in dead_now:
            _SYNCING_REFS.pop(k, None)

        if not candidates:
            _SYNCING_TIMER_ACTIVE = False
            if _SYNCING_REFS:
                _schedule_syncing_poll_timer()
            return False

        def _finish_poll(existing_paths: set) -> bool:
            global _SYNCING_TIMER_ACTIVE
            _SYNCING_TIMER_ACTIVE = False
            to_recheck: List[object] = []
            for norm_path, orig_ref in candidates:
                cur = _SYNCING_REFS.get(norm_path)
                if cur is None or cur[0] is not orig_ref:
                    continue
                cur_ref, cur_polls = cur
                fobj = cur_ref() if callable(cur_ref) else None
                if (
                    not _is_file_info_alive(fobj)
                    or cur_polls >= 180
                    or norm_path not in existing_paths
                ):
                    _SYNCING_REFS.pop(norm_path, None)
                    continue
                cached = _CACHE.get(norm_path)
                if cached is not None and str(cached.get("status", "")).strip().lower() != "syncing":
                    _SYNCING_REFS.pop(norm_path, None)
                    continue
                _SYNCING_REFS[norm_path] = (cur_ref, cur_polls + 1)
                _CACHE.invalidate(norm_path)
                to_recheck.append(fobj)

            for fobj in to_recheck:
                try:
                    fobj.invalidate_extension_info()  # type: ignore[attr-defined]
                except Exception:
                    pass

            if _SYNCING_REFS:
                _schedule_syncing_poll_timer()
            return False

        _check_paths_exist_async("syncing", [p for p, _ in candidates], _finish_poll)
        return False

    class _AsyncBadgeBatcher:
        """Coalesces GTK file-manager badge misses onto a single background worker thread."""

        _MAX_CANCELLED_HANDLES = 4096

        def __init__(self) -> None:
            self._cond = threading.Condition()
            self._pending: "deque[Tuple[str, object, object, object, object, int]]" = deque()
            self._op_seq = 0
            self._cancelled_hashable: "OrderedDict[object, int]" = OrderedDict()
            self._cancelled_unhashable: List[Tuple[object, int]] = []
            self._reenqueued_hashable: Dict[object, int] = {}
            self._reenqueued_unhashable: List[Tuple[object, int]] = []
            self._live_ops_hashable: Dict[object, List[int]] = {}
            self._live_ops_unhashable: List[Tuple[object, List[int]]] = []
            self._worker = threading.Thread(
                target=self._run_loop,
                name="openboxsync-fm-badges",
                daemon=True,
            )
            self._worker.start()

        @staticmethod
        def _handles_equal(a: object, b: object) -> bool:
            if a is b:
                return True
            try:
                return bool(a == b)
            except Exception:
                return False

        @staticmethod
        def _can_use_hash_table(handle: object) -> bool:
            """Returns True when `handle` is safe for O(1) dict lookup under value equality.

            C-extension wrappers (such as certain PyGObject boxed handles) may compare equal by
            underlying C pointer while inheriting `object.__hash__` or returning `id(self)`.
            Route those handles through the value-equality fallback list instead of dict lookup.
            """
            cls = type(handle)
            try:
                h = hash(handle)
            except TypeError:
                return False
            if cls.__eq__ is object.__eq__:
                return True
            if cls.__hash__ is object.__hash__:
                return False
            if h == id(handle) or h == object.__hash__(handle):
                return False
            return True

        def _get_cancel_seq_locked(self, handle: object) -> Optional[int]:
            if self._cancelled_hashable and self._can_use_hash_table(handle):
                try:
                    cseq = self._cancelled_hashable.get(handle)
                    if cseq is not None:
                        return cseq
                except TypeError:
                    pass
            if self._cancelled_unhashable:
                for existing, cseq in reversed(self._cancelled_unhashable):
                    if self._handles_equal(existing, handle):
                        return cseq
            return None

        def _get_reenqueued_seq_locked(self, handle: object) -> int:
            if self._reenqueued_hashable and self._can_use_hash_table(handle):
                try:
                    rseq = self._reenqueued_hashable.get(handle)
                    if rseq is not None:
                        return rseq
                except TypeError:
                    pass
            if self._reenqueued_unhashable:
                for existing, rseq in reversed(self._reenqueued_unhashable):
                    if self._handles_equal(existing, handle):
                        return rseq
            return 0

        def _clear_reenqueued_locked(self, handle: object) -> None:
            if self._reenqueued_hashable and self._can_use_hash_table(handle):
                try:
                    self._reenqueued_hashable.pop(handle, None)
                except TypeError:
                    pass
            if self._reenqueued_unhashable:
                self._reenqueued_unhashable = [
                    pair
                    for pair in self._reenqueued_unhashable
                    if not self._handles_equal(pair[0], handle)
                ]

        def _add_live_op_locked(self, handle: object, op_seq: int) -> None:
            if self._can_use_hash_table(handle):
                try:
                    seqs = self._live_ops_hashable.get(handle)
                    if seqs is None:
                        self._live_ops_hashable[handle] = [op_seq]
                    else:
                        seqs.append(op_seq)
                    return
                except TypeError:
                    pass
            for existing, seqs in self._live_ops_unhashable:
                if self._handles_equal(existing, handle):
                    seqs.append(op_seq)
                    return
            self._live_ops_unhashable.append((handle, [op_seq]))

        def _remove_live_op_locked(self, handle: object, op_seq: Optional[int]) -> None:
            if op_seq is None:
                return
            if self._live_ops_hashable and self._can_use_hash_table(handle):
                try:
                    seqs = self._live_ops_hashable.get(handle)
                    if seqs is not None:
                        try:
                            seqs.remove(op_seq)
                        except ValueError:
                            pass
                        if not seqs:
                            self._live_ops_hashable.pop(handle, None)
                        return
                except TypeError:
                    pass
            if self._live_ops_unhashable:
                kept: List[Tuple[object, List[int]]] = []
                changed = False
                for existing, seqs in self._live_ops_unhashable:
                    if self._handles_equal(existing, handle):
                        try:
                            seqs.remove(op_seq)
                            changed = True
                        except ValueError:
                            pass
                        if seqs:
                            kept.append((existing, seqs))
                        else:
                            changed = True
                    else:
                        kept.append((existing, seqs))
                if changed:
                    self._live_ops_unhashable = kept

        def _has_live_op_at_or_before_locked(self, handle: object, max_seq: int) -> bool:
            if self._live_ops_hashable and self._can_use_hash_table(handle):
                try:
                    seqs = self._live_ops_hashable.get(handle)
                    if seqs is not None and any(s <= max_seq for s in seqs):
                        return True
                except TypeError:
                    pass
            if self._live_ops_unhashable:
                for existing, seqs in self._live_ops_unhashable:
                    if self._handles_equal(existing, handle) and any(s <= max_seq for s in seqs):
                        return True
            return False

        def _remove_cancelled_locked(self, handle: object) -> bool:
            removed = False
            if self._cancelled_hashable and self._can_use_hash_table(handle):
                try:
                    if handle in self._cancelled_hashable:
                        self._cancelled_hashable.pop(handle, None)
                        removed = True
                except TypeError:
                    pass
            if self._cancelled_unhashable:
                kept: List[Tuple[object, int]] = []
                for existing, cseq in self._cancelled_unhashable:
                    if self._handles_equal(existing, handle):
                        removed = True
                    else:
                        kept.append((existing, cseq))
                if removed:
                    self._cancelled_unhashable = kept
            self._clear_reenqueued_locked(handle)
            return removed

        def _record_enqueue_locked(self, handle: object, op_seq: int) -> None:
            cseq = self._get_cancel_seq_locked(handle)
            if cseq is not None:
                if not self._has_live_op_at_or_before_locked(handle, cseq):
                    self._remove_cancelled_locked(handle)
                elif self._can_use_hash_table(handle):
                    try:
                        self._reenqueued_hashable[handle] = op_seq
                    except TypeError:
                        self._reenqueued_unhashable = [
                            pair
                            for pair in self._reenqueued_unhashable
                            if not self._handles_equal(pair[0], handle)
                        ]
                        self._reenqueued_unhashable.append((handle, op_seq))
                else:
                    self._reenqueued_unhashable = [
                        pair
                        for pair in self._reenqueued_unhashable
                        if not self._handles_equal(pair[0], handle)
                    ]
                    self._reenqueued_unhashable.append((handle, op_seq))
            self._add_live_op_locked(handle, op_seq)

        def _add_cancelled_locked(self, handle: object, cancel_seq: int) -> None:
            self._clear_reenqueued_locked(handle)
            if self._can_use_hash_table(handle):
                try:
                    self._cancelled_hashable[handle] = cancel_seq
                    self._cancelled_hashable.move_to_end(handle)
                    while len(self._cancelled_hashable) > self._MAX_CANCELLED_HANDLES:
                        evicted, _ = self._cancelled_hashable.popitem(last=False)
                        self._reenqueued_hashable.pop(evicted, None)
                    return
                except TypeError:
                    pass
            self._cancelled_unhashable = [
                pair
                for pair in self._cancelled_unhashable
                if not self._handles_equal(pair[0], handle)
            ]
            self._cancelled_unhashable.append((handle, cancel_seq))
            overflow = len(self._cancelled_unhashable) - self._MAX_CANCELLED_HANDLES
            if overflow > 0:
                del self._cancelled_unhashable[:overflow]

        def _is_cancelled_locked(self, handle: object) -> bool:
            cseq = self._get_cancel_seq_locked(handle)
            if cseq is None:
                return False
            return cseq >= self._get_reenqueued_seq_locked(handle)

        def _consume_cancelled_op_locked(
            self, handle: object, op_seq: Optional[int], completing: bool = True
        ) -> bool:
            cseq = self._get_cancel_seq_locked(handle)
            if cseq is None:
                if completing:
                    self._remove_live_op_locked(handle, op_seq)
                return False
            if op_seq is not None and op_seq > cseq:
                if completing:
                    self._remove_live_op_locked(handle, op_seq)
                return False
            rseq = self._get_reenqueued_seq_locked(handle)
            if op_seq is None and rseq > cseq:
                if completing:
                    self._remove_live_op_locked(handle, op_seq)
                return False
            self._remove_live_op_locked(handle, op_seq)
            if not self._has_live_op_at_or_before_locked(handle, cseq):
                self._remove_cancelled_locked(handle)
            return True

        def _release_batch_ops(self, batch: Sequence[Tuple[object, ...]]) -> None:
            with self._cond:
                for item in batch:
                    handle = item[2]
                    op_seq: Optional[int] = item[5] if len(item) > 5 else None  # type: ignore[assignment]
                    self._remove_live_op_locked(handle, op_seq)
                    cseq = self._get_cancel_seq_locked(handle)
                    if cseq is not None and not self._has_live_op_at_or_before_locked(handle, cseq):
                        self._remove_cancelled_locked(handle)

        def _drain_batch_locked(
            self,
        ) -> List[Tuple[str, object, object, object, object, int]]:
            batch: List[Tuple[str, object, object, object, object, int]] = []
            while self._pending and len(batch) < MAX_BADGE_QUERY_PATHS:
                item = self._pending.popleft()
                if self._consume_cancelled_op_locked(item[2], item[5], completing=False):
                    continue
                batch.append(item)
            return batch

        def enqueue(
            self,
            local_path: str,
            provider: object,
            handle: object,
            closure: object,
            file_info: object,
        ) -> None:
            with self._cond:
                self._op_seq += 1
                op_seq = self._op_seq
                self._record_enqueue_locked(handle, op_seq)
                self._pending.append(
                    (os.path.normpath(local_path), provider, handle, closure, file_info, op_seq)
                )
                self._cond.notify()

        def cancel(self, handle: object) -> None:
            with self._cond:
                self._op_seq += 1
                self._add_cancelled_locked(handle, self._op_seq)

        def is_cancelled(self, handle: object) -> bool:
            with self._cond:
                return self._is_cancelled_locked(handle)

        def _consume_cancelled(
            self, handle: object, op_seq: Optional[int] = None
        ) -> bool:
            with self._cond:
                return self._consume_cancelled_op_locked(handle, op_seq)

        def _run_loop(self) -> None:
            global _SYNCING_OFFLINE_STREAK
            while True:
                batch: List[Tuple[str, object, object, object, object, int]] = []
                ipc_ok = False
                batch_epoch: Optional[str] = None
                try:
                    with self._cond:
                        while not self._pending:
                            self._cond.wait()
                        deadline = time.monotonic() + ASYNC_COALESCE_DELAY_SECS
                        while len(self._pending) < MAX_BADGE_QUERY_PATHS:
                            rem = deadline - time.monotonic()
                            if rem <= 0:
                                break
                            self._cond.wait(timeout=rem)
                        batch = self._drain_batch_locked()

                    if not batch:
                        continue

                    unique_paths = list(dict.fromkeys(item[0] for item in batch))
                    cfg = resolve_runtime_config()
                    batch_epoch = _sync_cache_epoch(cfg)
                    fetched, ipc_ok = query_path_badges_with_status(
                        cfg["socket_path"], unique_paths, timeout=0.5
                    )
                    if ipc_ok:
                        _SYNCING_OFFLINE_STREAK = 0
                    else:
                        _SYNCING_OFFLINE_STREAK = min(_SYNCING_OFFLINE_STREAK + 1, 10)
                        missing_offline = [p for p in unique_paths if p not in fetched]
                        _CACHE.clear_stale_syncing(missing_offline)
                    with _BADGE_EPOCH_LOCK:
                        current_ep = (
                            _LAST_BADGE_EPOCH if _LAST_BADGE_EPOCH is not None else "0"
                        )
                        if current_ep == batch_epoch:
                            _CACHE.put_many(
                                fetched,
                                requested_paths=unique_paths if ipc_ok else None,
                            )
                except Exception:
                    pass
                finally:
                    if batch:
                        scheduled = False
                        if _GLIB is not None:
                            try:
                                _GLIB.idle_add(
                                    self._complete_on_main_loop, batch, ipc_ok, batch_epoch
                                )
                                scheduled = True
                            except Exception:
                                pass
                        if not scheduled:
                            self._release_batch_ops(batch)

        def _complete_on_main_loop(
            self,
            batch: Sequence[Tuple[object, ...]],
            ipc_ok: bool,
            batch_epoch: Optional[str] = None,
            *,
            stale_epoch: bool = False,
        ) -> bool:
            effective_stale = bool(stale_epoch) or (
                batch_epoch is not None and not _is_cache_epoch_current(batch_epoch)
            )
            for item in batch:
                norm_path = str(item[0])
                provider = item[1]
                handle = item[2]
                closure = item[3]
                file_info = item[4]
                op_seq: Optional[int] = item[5] if len(item) > 5 else None  # type: ignore[assignment]
                if self._consume_cancelled(handle, op_seq):
                    continue
                needs_re_invalidate = effective_stale
                if not effective_stale:
                    entry = _CACHE.get(norm_path)
                    if ipc_ok and entry is None:
                        needs_re_invalidate = True
                    else:
                        status_str = str(entry.get("status", "")).strip().lower() if entry else ""
                        if entry and entry.get("sync_root_id") is not None:
                            _remember_visible_root_ref(norm_path, file_info)
                        emblem = status_to_emblem(status_str if status_str else None)
                        if emblem:
                            try:
                                file_info.add_emblem(emblem)  # type: ignore[attr-defined]
                            except Exception:
                                pass
                        if status_str == "syncing" and ipc_ok:
                            _track_syncing_file_info(norm_path, file_info)
                        else:
                            _SYNCING_REFS.pop(norm_path, None)
                if callable(_INVOKE_UPDATE_COMPLETE):
                    try:
                        _INVOKE_UPDATE_COMPLETE(
                            closure,
                            provider,
                            handle,
                            _FM.OperationResult.COMPLETE,
                        )
                    except Exception:
                        pass
                if needs_re_invalidate:
                    _invalidate_file_info_on_main_loop(file_info)
            return False

    _BATCHER: Optional[_AsyncBadgeBatcher] = _AsyncBadgeBatcher() if _SUPPORTS_ASYNC_INFO else None
    _start_badges_config_monitor()

    class OpenBoxSyncExtension(  # type: ignore[misc]
        _GOBJECT.GObject,
        _FM.InfoProvider,
        _FM.MenuProvider,
    ):
        def __init__(self) -> None:
            super().__init__()
            _start_badges_config_monitor()

        if _SUPPORTS_ASYNC_INFO:

            def update_file_info_full(  # noqa: ANN001
                self,
                provider,
                handle,
                closure,
                file_info,
            ):
                local_path = _uri_to_local_path(file_info.get_uri())
                if not local_path:
                    return _FM.OperationResult.COMPLETE
                _sync_cache_epoch(resolve_runtime_config())
                entry = _CACHE.get(local_path)
                if entry is not None:
                    norm_path = os.path.normpath(local_path)
                    if entry.get("sync_root_id") is not None:
                        _remember_visible_root_ref(norm_path, file_info)
                    status_str = str(entry.get("status", "")).strip().lower()
                    emblem = status_to_emblem(status_str)
                    if emblem:
                        file_info.add_emblem(emblem)
                    if status_str == "syncing":
                        _track_syncing_file_info(norm_path, file_info)
                    return _FM.OperationResult.COMPLETE
                if _BATCHER is not None:
                    _BATCHER.enqueue(local_path, provider, handle, closure, file_info)
                    return _FM.OperationResult.IN_PROGRESS
                return _FM.OperationResult.COMPLETE

            def cancel_update(self, _provider, handle) -> None:  # noqa: ANN001
                if _BATCHER is not None:
                    _BATCHER.cancel(handle)

        else:

            def update_file_info(self, file_info) -> None:  # noqa: ANN001
                local_path = _uri_to_local_path(file_info.get_uri())
                if not local_path:
                    return
                cfg = resolve_runtime_config()
                _sync_cache_epoch(cfg)
                entry = _CACHE.get(local_path)
                if entry is None:
                    fetched, ipc_ok = query_path_badges_with_status(
                        cfg["socket_path"], [local_path], timeout=0.25
                    )
                    if not ipc_ok and os.path.normpath(local_path) not in fetched:
                        _CACHE.clear_stale_syncing([local_path])
                    _CACHE.put_many(
                        fetched,
                        requested_paths=[local_path] if ipc_ok else None,
                    )
                    entry = _CACHE.get(local_path)
                if not entry:
                    return
                if entry.get("sync_root_id") is not None:
                    _remember_visible_root_ref(os.path.normpath(local_path), file_info)
                emblem = status_to_emblem(str(entry.get("status", "")))
                if emblem:
                    file_info.add_emblem(emblem)

        def _wrap_in_submenu(self, prefix: str, child_items: List[object]) -> List[object]:
            if not child_items:
                return []
            if hasattr(_FM, "Menu") and hasattr(_FM.MenuItem, "set_submenu"):
                try:
                    root_item = _FM.MenuItem(
                        name=f"OpenBoxSync::{prefix}Root",
                        label="OpenBoxSync",
                        tip="OpenBoxSync cloud sync actions",
                        icon=ICON_APP,
                    )
                    sub = _FM.Menu()
                    root_item.set_submenu(sub)
                    for ch in child_items:
                        sub.append_item(ch)
                    return [root_item]
                except Exception:
                    pass
            return child_items

        def _spawn_cli_action(
            self,
            _menu_item,
            cli_subargs: List[str],
            target_paths: List[str],
            file_objs: List[object],
            wait_and_invalidate: bool,
        ) -> None:
            def _worker() -> None:
                cfg = resolve_runtime_config()
                cmd = _build_cli_base_argv(cfg) + list(cli_subargs) + ["--"] + list(target_paths)
                env = sanitized_host_env(cfg.get("real_home"))
                try:
                    if wait_and_invalidate:
                        res = subprocess.run(
                            cmd,
                            env=env,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE,
                            text=True,
                            timeout=CLI_ACTION_TIMEOUT_SECS,
                            check=False,
                        )
                        if res.returncode == 2:
                            err_line = _extract_first_error_line(res.stderr)
                            if err_line:
                                _notify_desktop(
                                    "OpenBoxSync Error",
                                    err_line,
                                    is_error=True,
                                )
                    else:
                        subprocess.Popen(
                            cmd,
                            env=env,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            start_new_session=True,
                        )
                except subprocess.TimeoutExpired:
                    _notify_desktop(
                        "OpenBoxSync",
                        "Action is still running in the background; check the OpenBoxSync tray icon.",
                        is_error=False,
                    )
                except Exception as exc:
                    _notify_desktop("OpenBoxSync Error", str(exc), is_error=True)
                finally:
                    if wait_and_invalidate:
                        for p in target_paths:
                            _CACHE.invalidate(p)
                        for fobj in file_objs:
                            _invalidate_file_info_on_main_loop(fobj)

            threading.Thread(target=_worker, daemon=True).start()

        def get_file_items(self, *args):  # noqa: ANN002
            files = args[-1] if args else []
            if not files:
                return []

            cfg = resolve_runtime_config()
            if _FM_NAME == "Nemo" and _has_native_nemo_actions(cfg.get("real_home")):
                return []

            selected_paths: List[Tuple[str, object]] = []
            for f in files:
                p = _uri_to_local_path(f.get_uri())
                if p:
                    selected_paths.append((os.path.normpath(p), f))
            if not selected_paths:
                return []

            _sync_cache_epoch(cfg)
            missing = [p for p, _ in selected_paths if _CACHE.get(p) is None]
            if missing:
                fetched, ipc_ok = query_path_badges_with_status(
                    cfg["socket_path"], missing, timeout=0.25
                )
                _CACHE.put_many(
                    fetched,
                    requested_paths=missing if ipc_ok else None,
                )

            in_root_items: List[Tuple[str, object, Dict[str, object]]] = []
            for p, fobj in selected_paths:
                info = _CACHE.get(p)
                if info and info.get("sync_root_id") is not None:
                    in_root_items.append((p, fobj, info))
            if not in_root_items:
                return []

            paths_only = [p for p, _, _ in in_root_items]
            fobjs_only = [fobj for _, fobj, _ in in_root_items]
            first_path, _, first_info = in_root_items[0]
            first_dir = (
                first_path if bool(first_info.get("is_dir")) else os.path.dirname(first_path)
            )
            any_non_backup = any(
                i.get("sync_mode") != "backup_upload_only" for _, _, i in in_root_items
            )

            use_sub = hasattr(_FM, "Menu") and hasattr(_FM.MenuItem, "set_submenu")
            pfx = "" if use_sub else "OpenBoxSync: "
            menu_items: List[object] = []

            item_copy_link = _FM.MenuItem(
                name="OpenBoxSync::CopyBoxLink",
                label=f"{pfx}Copy Box Link",
                tip="Copy (or create) the Box shared link, uploading unsynced edits first",
                icon=ICON_COPY_LINK,
            )
            item_copy_link.connect(
                "activate",
                self._spawn_cli_action,
                ["share-link", "--notify"],
                paths_only,
                fobjs_only,
                True,
            )
            menu_items.append(item_copy_link)

            item_open_web = _FM.MenuItem(
                name="OpenBoxSync::OpenOnBoxWeb",
                label=f"{pfx}Open on Box Website",
                tip="Open the selected synced item(s) directly in your browser on Box",
                icon=ICON_OPEN_WEB,
            )
            item_open_web.connect(
                "activate",
                self._spawn_cli_action,
                ["open-web", "--notify"],
                paths_only,
                fobjs_only,
                True,
            )
            menu_items.append(item_open_web)

            if any_non_backup:
                item_pin = _FM.MenuItem(
                    name="OpenBoxSync::KeepOffline",
                    label=f"{pfx}Keep on This PC (Offline)",
                    tip="Download and keep full local copy on this PC",
                    icon=ICON_KEEP_OFFLINE,
                )
                item_pin.connect(
                    "activate",
                    self._spawn_cli_action,
                    ["pin", "--notify"],
                    paths_only,
                    fobjs_only,
                    True,
                )
                menu_items.append(item_pin)

                item_unpin = _FM.MenuItem(
                    name="OpenBoxSync::MakeOnlineOnly",
                    label=f"{pfx}Keep Online-Only (0 B Here)",
                    tip="Free local disk space while keeping item visible on demand at 0 B",
                    icon=ICON_ONLINE_ONLY,
                )
                item_unpin.connect(
                    "activate",
                    self._spawn_cli_action,
                    ["unpin", "--notify"],
                    paths_only,
                    fobjs_only,
                    True,
                )
                menu_items.append(item_unpin)

                item_unsync = _FM.MenuItem(
                    name="OpenBoxSync::UnsyncFromPc",
                    label=f"{pfx}Unsync from This PC (Keep on Box)",
                    tip="Remove clean local copy from this PC and exclude locally while keeping safe on Box",
                    icon=ICON_UNSYNC,
                )
                item_unsync.connect(
                    "activate",
                    self._spawn_cli_action,
                    ["unsync", "--notify"],
                    paths_only,
                    fobjs_only,
                    True,
                )
                menu_items.append(item_unsync)

            if len(in_root_items) == 1 and any_non_backup:
                item_cloud_here = _FM.MenuItem(
                    name="OpenBoxSync::ShowUnsyncedHere",
                    label=f"{pfx}Show Unsynced Box Folders Here...",
                    tip="List Box cloud folders at this location that are not currently synced to this PC",
                    icon=ICON_APP,
                )
                item_cloud_here.connect(
                    "activate",
                    self._spawn_cli_action,
                    ["--ui", "--cloud-here"],
                    [first_dir],
                    [],
                    False,
                )
                menu_items.append(item_cloud_here)

            item_refresh = _FM.MenuItem(
                name="OpenBoxSync::RefreshFromBox",
                label=f"{pfx}Refresh from Box",
                tip="Refresh only the selected folder or item against Box",
                icon=ICON_REFRESH,
            )
            item_refresh.connect(
                "activate",
                self._spawn_cli_action,
                ["refresh", "--notify"],
                paths_only,
                fobjs_only,
                True,
            )
            menu_items.append(item_refresh)

            item_folders = _FM.MenuItem(
                name="OpenBoxSync::OpenFoldersUi",
                label=f"{pfx}Open OpenBoxSync Folders & Cache...",
                tip="Open My Folders focused on this folder",
                icon=ICON_APP,
            )
            item_folders.connect(
                "activate",
                self._spawn_cli_action,
                ["--ui", "--folders"],
                [first_path],
                [],
                False,
            )
            menu_items.append(item_folders)

            return self._wrap_in_submenu("Selection", menu_items)

        def get_background_items(self, *args):  # noqa: ANN002
            current_folder = args[-1] if args else None
            if current_folder is None:
                return []
            cfg = resolve_runtime_config()
            if _FM_NAME == "Nemo" and _has_native_nemo_actions(cfg.get("real_home")):
                return []

            folder_path = _uri_to_local_path(current_folder.get_uri())
            if not folder_path:
                return []
            norm_dir = os.path.normpath(folder_path)

            _sync_cache_epoch(cfg)
            info = _CACHE.get(norm_dir)
            if info is None:
                fetched, ipc_ok = query_path_badges_with_status(
                    cfg["socket_path"], [norm_dir], timeout=0.25
                )
                _CACHE.put_many(
                    fetched,
                    requested_paths=[norm_dir] if ipc_ok else None,
                )
                info = _CACHE.get(norm_dir)
            if not info or info.get("sync_root_id") is None:
                return []

            use_sub = hasattr(_FM, "Menu") and hasattr(_FM.MenuItem, "set_submenu")
            pfx = "" if use_sub else "OpenBoxSync: "
            bg_items: List[object] = []

            item_bg_copy_link = _FM.MenuItem(
                name="OpenBoxSync::BgCopyBoxLink",
                label=f"{pfx}Copy Box Link",
                tip="Copy (or create) the Box shared link for this folder",
                icon=ICON_COPY_LINK,
            )
            item_bg_copy_link.connect(
                "activate",
                self._spawn_cli_action,
                ["share-link", "--notify"],
                [norm_dir],
                [current_folder],
                True,
            )
            bg_items.append(item_bg_copy_link)

            item_bg_open_web = _FM.MenuItem(
                name="OpenBoxSync::BgOpenOnBoxWeb",
                label=f"{pfx}Open on Box Website",
                tip="Open this folder directly in your browser on Box",
                icon=ICON_OPEN_WEB,
            )
            item_bg_open_web.connect(
                "activate",
                self._spawn_cli_action,
                ["open-web", "--notify"],
                [norm_dir],
                [current_folder],
                True,
            )
            bg_items.append(item_bg_open_web)

            if info.get("sync_mode") != "backup_upload_only":
                item_bg_pin = _FM.MenuItem(
                    name="OpenBoxSync::BgKeepOffline",
                    label=f"{pfx}Keep on This PC (Offline)",
                    tip="Download and keep full local copy of this folder on this PC",
                    icon=ICON_KEEP_OFFLINE,
                )
                item_bg_pin.connect(
                    "activate",
                    self._spawn_cli_action,
                    ["pin", "--notify"],
                    [norm_dir],
                    [current_folder],
                    True,
                )
                bg_items.append(item_bg_pin)

                item_bg_unpin = _FM.MenuItem(
                    name="OpenBoxSync::BgMakeOnlineOnly",
                    label=f"{pfx}Keep Online-Only (0 B Here)",
                    tip="Free local disk space while keeping this folder visible on demand at 0 B",
                    icon=ICON_ONLINE_ONLY,
                )
                item_bg_unpin.connect(
                    "activate",
                    self._spawn_cli_action,
                    ["unpin", "--notify"],
                    [norm_dir],
                    [current_folder],
                    True,
                )
                bg_items.append(item_bg_unpin)

                item_cloud_here = _FM.MenuItem(
                    name="OpenBoxSync::BgShowUnsyncedHere",
                    label=f"{pfx}Show Unsynced Box Folders Here...",
                    tip="List Box cloud folders inside this directory that are not synced to this PC",
                    icon=ICON_APP,
                )
                item_cloud_here.connect(
                    "activate",
                    self._spawn_cli_action,
                    ["--ui", "--cloud-here"],
                    [norm_dir],
                    [],
                    False,
                )
                bg_items.append(item_cloud_here)

            item_refresh = _FM.MenuItem(
                name="OpenBoxSync::BgRefreshFromBox",
                label=f"{pfx}Refresh from Box",
                tip="Refresh this folder against Box",
                icon=ICON_REFRESH,
            )
            item_refresh.connect(
                "activate",
                self._spawn_cli_action,
                ["refresh", "--notify"],
                [norm_dir],
                [current_folder],
                True,
            )
            bg_items.append(item_refresh)

            item_folders = _FM.MenuItem(
                name="OpenBoxSync::BgOpenFoldersUi",
                label=f"{pfx}Open OpenBoxSync Folders & Cache...",
                tip="Open My Folders focused on this folder",
                icon=ICON_APP,
            )
            item_folders.connect(
                "activate",
                self._spawn_cli_action,
                ["--ui", "--folders"],
                [norm_dir],
                [],
                False,
            )
            bg_items.append(item_folders)

            return self._wrap_in_submenu("Background", bg_items)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="openboxsync_badges.py",
        description="OpenBoxSync file manager badge & GIO emblem helper (Unofficial — not affiliated with Box, Inc.)",
    )
    parser.add_argument("--socket", help="Explicit run.sock path override")
    parser.add_argument("--query", nargs="+", metavar="PATH", help="Query badge JSON for path(s)")
    parser.add_argument("--pin", nargs="+", metavar="PATH", help="Pin path(s) offline")
    parser.add_argument("--unpin", nargs="+", metavar="PATH", help="Make path(s) online-only")
    parser.add_argument(
        "--apply-gio-emblems",
        nargs="+",
        metavar="PATH",
        help="Apply GIO metadata::emblems for path(s)",
    )
    parser.add_argument(
        "--clear-gio-emblems",
        nargs="+",
        metavar="PATH",
        help="Clear GIO metadata::emblems on path(s)",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Recursively walk directory paths when clearing GIO emblems",
    )
    args = parser.parse_args(argv)

    cfg = resolve_runtime_config()
    sock = args.socket or cfg["socket_path"]

    if args.query:
        badges = query_path_badges(sock, args.query, timeout=2.0)
        ordered = [
            badges.get(
                os.path.normpath(p),
                {"path": p, "status": "untracked", "pinned": False},
            )
            for p in args.query
        ]
        print(json.dumps(ordered, indent=2))
        return 0

    if args.pin:
        rc = 0
        for p in args.pin:
            ok, msg, _ = set_path_pinned(sock, p, True)
            stream = sys.stdout if ok else sys.stderr
            print(msg, file=stream)
            if not ok:
                rc = 1
        return rc

    if args.unpin:
        rc = 0
        for p in args.unpin:
            ok, msg, _ = set_path_pinned(sock, p, False)
            stream = sys.stdout if ok else sys.stderr
            print(msg, file=stream)
            if not ok:
                rc = 1
        return rc

    if args.apply_gio_emblems:
        apply_gio_emblems(args.apply_gio_emblems, socket_path=sock)
        return 0

    if args.clear_gio_emblems:
        clear_gio_emblems(args.clear_gio_emblems, recursive=args.recursive)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
