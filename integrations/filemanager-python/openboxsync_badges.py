#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# OpenBoxSync File Manager Badges & Context Menu Extension (Nautilus / Nemo / Caja / GIO)
# Unofficial — not affiliated with Box, Inc. Provided AS IS without warranty.

"""Stdlib-only OpenBoxSync Unix-socket badge client, GIO emblem helper, and
GObject extension for GNOME Files (Nautilus), Cinnamon (Nemo), and MATE (Caja).
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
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
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

MAX_IPC_BYTES = 1024 * 1024
MAX_BADGE_QUERY_PATHS = 512
XATTR_STATUS = "user.openboxsync.status"
EMBLEM_PREFIX = "emblem-openboxsync-"
STEADY_CACHE_TTL_SECS = 15.0
SYNCING_CACHE_TTL_SECS = 2.0
CONFIG_RECHECK_INTERVAL_SECS = 5.0
ASYNC_COALESCE_DELAY_SECS = 0.03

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
) -> Dict[str, str]:
    use_cache = env is None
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
                file_cfg = {
                    k: str(v)
                    for k, v in loaded.items()
                    if isinstance(v, str) and v.strip()
                }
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
    }
    if use_cache:
        with _RUNTIME_CFG_LOCK:
            _RUNTIME_CFG_CACHE[home] = (now_mono, cur_mtime, dict(resolved))
    return resolved


def status_to_emblem(status: Optional[str]) -> Optional[str]:
    if not status:
        return None
    return STATUS_TO_EMBLEM.get(status.strip().lower())


def send_ipc_request(
    socket_path: str,
    request_obj: Dict[str, object],
    timeout: float = 0.5,
) -> Optional[Dict[str, object]]:
    if not socket_path or not os.path.exists(socket_path):
        return None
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
                return None
            decoded = json.loads(b"".join(chunks).decode("utf-8"))
            return decoded if isinstance(decoded, dict) else None
    except Exception:
        return None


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
    resp = send_ipc_request(
        socket_path,
        {"op": "set_path_pinned", "path": os.path.normpath(path), "pinned": bool(pinned)},
        timeout=timeout,
    )
    if not resp:
        return False, "OpenBoxSync daemon is not running", None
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
                "folder-cloud",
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


def convert_subtree_mode(
    socket_path: str,
    path: str,
    restore_local: bool,
    timeout: float = 120.0,
) -> Tuple[bool, str]:
    op = "restore_subtree_local" if restore_local else "make_subtree_online_only"
    resp = send_ipc_request(
        socket_path,
        {"op": op, "path": os.path.normpath(path)},
        timeout=timeout,
    )
    if not resp:
        return False, "OpenBoxSync daemon is not running"
    if resp.get("status") == "ok" and resp.get("kind") == "root_updated":
        return True, "Restored folder to local sync" if restore_local else "Converted folder to Online-Only (0 B)"
    if resp.get("status") == "ok" and resp.get("kind") == "dirty_files_blocked":
        data = resp.get("data")
        dirty = data.get("dirty_paths") if isinstance(data, dict) else None
        if isinstance(dirty, list) and dirty:
            return (
                False,
                f"Blocked by {len(dirty)} unsynced file(s) (including {dirty[0]}). Wait for sync to finish and try again.",
            )
        return False, "Blocked by unsynced local files. Wait for sync to finish and try again."
    return False, str(resp.get("message") or "Operation failed")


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


def apply_gio_emblems(
    paths: Sequence[str],
    socket_path: Optional[str] = None,
    gio_bin: str = "gio",
    real_home: Optional[str] = None,
) -> int:
    cfg = resolve_runtime_config(real_home=real_home)
    sock = socket_path or cfg["socket_path"]
    target_paths: List[str] = []
    for p in paths:
        norm = os.path.normpath(p)
        if os.path.exists(norm):
            target_paths.append(norm)
            if os.path.isdir(norm):
                try:
                    for child in os.listdir(norm):
                        if not child.startswith("."):
                            target_paths.append(os.path.join(norm, child))
                except OSError:
                    pass
    if not target_paths:
        return 0

    badges = query_path_badges(sock, target_paths, timeout=1.0)
    env = sanitized_host_env(cfg["real_home"])
    updated = 0
    for p in target_paths:
        info = badges.get(os.path.normpath(p))
        emblem = status_to_emblem(str(info.get("status", "")) if info else None)
        try:
            if emblem:
                res = subprocess.run(
                    [gio_bin, "set", "-t", "stringv", p, "metadata::emblems", emblem],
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
) -> int:
    env = sanitized_host_env(real_home)
    cleared = 0
    for p in paths:
        norm = os.path.normpath(p)
        if not os.path.exists(norm):
            continue
        try:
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
    return urllib.parse.unquote(parsed.path)


def _detect_gi_filemanager_module():
    if __name__ == "__main__":
        return None, None

    try:
        import gi  # type: ignore
        from gi.repository import GObject  # type: ignore
    except Exception:
        return None, None

    mod_path = (__file__ or "").lower()
    if "nemo-python" in mod_path:
        order = ("Nemo",)
    elif "caja-python" in mod_path:
        order = ("Caja",)
    elif "nautilus-python" in mod_path:
        order = ("Nautilus",)
    else:
        order = ("Nautilus", "Nemo", "Caja")

    for name in order:
        for ver in ("4.0", "3.0", "2.0", None):
            try:
                if ver is not None:
                    gi.require_version(name, ver)
                fm_mod = getattr(__import__("gi.repository", fromlist=[name]), name)
                return GObject, fm_mod
            except Exception:
                continue
    return None, None


_GOBJECT, _FM = _detect_gi_filemanager_module()

if _GOBJECT is not None and _FM is not None:
    try:
        from gi.repository import GLib as _GLIB  # type: ignore
    except Exception:
        _GLIB = None

    _CACHE = BadgeCache()
    _SUPPORTS_ASYNC_INFO = (
        _GLIB is not None
        and hasattr(_FM, "OperationResult")
        and hasattr(_FM.InfoProvider, "update_complete_invoke")
    )
    _SYNCING_REFS: Dict[str, object] = {}
    _SYNCING_TIMER_ACTIVE = False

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

    def _track_syncing_file_info(norm_path: str, file_info: object) -> None:
        global _SYNCING_TIMER_ACTIVE
        if _GLIB is None:
            return
        try:
            _SYNCING_REFS[norm_path] = weakref.ref(file_info)
        except TypeError:
            _SYNCING_REFS[norm_path] = lambda: file_info
        if not _SYNCING_TIMER_ACTIVE:
            _SYNCING_TIMER_ACTIVE = True
            _GLIB.timeout_add_seconds(max(1, int(SYNCING_CACHE_TTL_SECS)), _poll_syncing_refs)

    def _poll_syncing_refs() -> bool:
        global _SYNCING_TIMER_ACTIVE
        if not _SYNCING_REFS:
            _SYNCING_TIMER_ACTIVE = False
            return False

        dead_or_settled: List[str] = []
        to_recheck: List[object] = []
        for norm_path, ref in list(_SYNCING_REFS.items()):
            fobj = ref() if callable(ref) else None
            if fobj is None:
                dead_or_settled.append(norm_path)
                continue
            cached = _CACHE.get(norm_path)
            if cached is not None and str(cached.get("status", "")).strip().lower() != "syncing":
                dead_or_settled.append(norm_path)
                continue
            _CACHE.invalidate(norm_path)
            to_recheck.append(fobj)

        for k in dead_or_settled:
            _SYNCING_REFS.pop(k, None)

        for fobj in to_recheck:
            try:
                fobj.invalidate_extension_info()  # type: ignore[attr-defined]
            except Exception:
                pass

        if not _SYNCING_REFS:
            _SYNCING_TIMER_ACTIVE = False
            return False
        return True

    class _AsyncBadgeBatcher:
        """Coalesces GTK file-manager badge misses onto a single background worker thread."""

        def __init__(self) -> None:
            self._cond = threading.Condition()
            self._pending: List[Tuple[str, object, object, object, object]] = []
            self._worker = threading.Thread(
                target=self._run_loop,
                name="openboxsync-fm-badges",
                daemon=True,
            )
            self._worker.start()

        def enqueue(
            self,
            local_path: str,
            provider: object,
            handle: object,
            closure: object,
            file_info: object,
        ) -> None:
            with self._cond:
                self._pending.append((os.path.normpath(local_path), provider, handle, closure, file_info))
                self._cond.notify()

        def _run_loop(self) -> None:
            while True:
                batch: List[Tuple[str, object, object, object, object]] = []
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
                        batch = self._pending[:MAX_BADGE_QUERY_PATHS]
                        del self._pending[:MAX_BADGE_QUERY_PATHS]

                    unique_paths = list(dict.fromkeys(item[0] for item in batch))
                    cfg = resolve_runtime_config()
                    fetched, ipc_ok = query_path_badges_with_status(
                        cfg["socket_path"], unique_paths, timeout=0.5
                    )
                    _CACHE.put_many(
                        fetched,
                        requested_paths=unique_paths if ipc_ok else None,
                    )
                except Exception:
                    pass
                finally:
                    if batch and _GLIB is not None:
                        try:
                            _GLIB.idle_add(self._complete_on_main_loop, batch)
                        except Exception:
                            pass

        @staticmethod
        def _complete_on_main_loop(
            batch: List[Tuple[str, object, object, object, object]],
        ) -> bool:
            for norm_path, provider, handle, closure, file_info in batch:
                entry = _CACHE.get(norm_path)
                status_str = str(entry.get("status", "")).strip().lower() if entry else ""
                emblem = status_to_emblem(status_str if status_str else None)
                if emblem:
                    try:
                        file_info.add_emblem(emblem)  # type: ignore[attr-defined]
                    except Exception:
                        pass
                if status_str == "syncing":
                    _track_syncing_file_info(norm_path, file_info)
                else:
                    _SYNCING_REFS.pop(norm_path, None)
                try:
                    _FM.InfoProvider.update_complete_invoke(
                        closure,
                        provider,
                        handle,
                        _FM.OperationResult.COMPLETE,
                    )
                except Exception:
                    pass
            return False

    _BATCHER: Optional[_AsyncBadgeBatcher] = _AsyncBadgeBatcher() if _SUPPORTS_ASYNC_INFO else None

    class OpenBoxSyncExtension(  # type: ignore[misc]
        _GOBJECT.GObject,
        _FM.InfoProvider,
        _FM.MenuProvider,
    ):
        def __init__(self) -> None:
            super().__init__()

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
                entry = _CACHE.get(local_path)
                if entry is not None:
                    status_str = str(entry.get("status", "")).strip().lower()
                    emblem = status_to_emblem(status_str)
                    if emblem:
                        file_info.add_emblem(emblem)
                    if status_str == "syncing":
                        _track_syncing_file_info(os.path.normpath(local_path), file_info)
                    return _FM.OperationResult.COMPLETE
                if _BATCHER is not None:
                    _BATCHER.enqueue(local_path, provider, handle, closure, file_info)
                    return _FM.OperationResult.IN_PROGRESS
                return _FM.OperationResult.COMPLETE

        else:

            def update_file_info(self, file_info) -> None:  # noqa: ANN001
                local_path = _uri_to_local_path(file_info.get_uri())
                if not local_path:
                    return
                entry = _CACHE.get(local_path)
                if entry is None:
                    cfg = resolve_runtime_config()
                    fetched, ipc_ok = query_path_badges_with_status(
                        cfg["socket_path"], [local_path], timeout=0.25
                    )
                    _CACHE.put_many(
                        fetched,
                        requested_paths=[local_path] if ipc_ok else None,
                    )
                    entry = _CACHE.get(local_path)
                if not entry:
                    return
                emblem = status_to_emblem(str(entry.get("status", "")))
                if emblem:
                    file_info.add_emblem(emblem)

        def get_file_items(self, *args):  # noqa: ANN002
            files = args[-1] if args else []
            if not files:
                return []

            selected_paths: List[Tuple[str, object]] = []
            for f in files:
                p = _uri_to_local_path(f.get_uri())
                if p:
                    selected_paths.append((os.path.normpath(p), f))
            if not selected_paths:
                return []

            cfg = resolve_runtime_config()
            missing = [p for p, _ in selected_paths if _CACHE.get(p) is None]
            if missing:
                fetched, ipc_ok = query_path_badges_with_status(
                    cfg["socket_path"], missing, timeout=0.25
                )
                _CACHE.put_many(
                    fetched,
                    requested_paths=missing if ipc_ok else None,
                )

            online_only_items: List[Tuple[str, object, Dict[str, object]]] = []
            disk_sync_dirs: List[Tuple[str, object, Dict[str, object]]] = []
            for p, fobj in selected_paths:
                info = _CACHE.get(p)
                if not info:
                    continue
                if info.get("sync_mode") == "online_only":
                    online_only_items.append((p, fobj, info))
                elif (
                    info.get("sync_mode") in ("active_two_way", "low_freq_clone")
                    and bool(info.get("is_dir"))
                ):
                    disk_sync_dirs.append((p, fobj, info))

            items = []
            if online_only_items:
                any_unpinned = any(not bool(i.get("pinned")) for _, _, i in online_only_items)
                any_pinned = any(bool(i.get("pinned")) for _, _, i in online_only_items)
                all_dirs = all(bool(i.get("is_dir")) for _, _, i in online_only_items)

                if any_unpinned or all_dirs:
                    keep_item = _FM.MenuItem(
                        name="OpenBoxSync::KeepOffline",
                        label="OpenBoxSync: Always Keep Offline",
                        tip="Download and keep selected Box item(s) available offline",
                        icon="emblem-openboxsync-offline",
                    )
                    keep_item.connect(
                        "activate",
                        self._on_set_pinned,
                        [(p, fobj) for p, fobj, _ in online_only_items],
                        True,
                    )
                    items.append(keep_item)

                if any_pinned or all_dirs:
                    free_item = _FM.MenuItem(
                        name="OpenBoxSync::MakeOnlineOnly",
                        label="OpenBoxSync: Make Online-Only",
                        tip="Remove clean offline copy to free local disk space while keeping file on Box",
                        icon="emblem-openboxsync-online-only",
                    )
                    free_item.connect(
                        "activate",
                        self._on_set_pinned,
                        [(p, fobj) for p, fobj, _ in online_only_items],
                        False,
                    )
                    items.append(free_item)

                if len(online_only_items) == 1 and all_dirs:
                    oo_path, oo_fobj, _ = online_only_items[0]
                    restore_item = _FM.MenuItem(
                        name="OpenBoxSync::RestoreSubtreeLocal",
                        label="OpenBoxSync: Restore Subfolder to Local Sync",
                        tip="Unmount Online-Only subfolder carve-out and restore full local sync inside its parent root",
                        icon="emblem-openboxsync-offline",
                    )
                    restore_item.connect(
                        "activate",
                        self._on_convert_subtree,
                        oo_path,
                        oo_fobj,
                        True,
                    )
                    items.append(restore_item)

            if len(selected_paths) == 1 and len(disk_sync_dirs) == 1:
                sub_path, sub_fobj, _ = disk_sync_dirs[0]
                carve_item = _FM.MenuItem(
                    name="OpenBoxSync::MakeSubtreeOnlineOnly",
                    label="OpenBoxSync: Convert Subfolder to Online-Only (0 B)",
                    tip="Dehydrate clean local files and mount this subfolder on demand via /dev/fuse at 0 B",
                    icon="emblem-openboxsync-online-only",
                )
                carve_item.connect(
                    "activate",
                    self._on_convert_subtree,
                    sub_path,
                    sub_fobj,
                    False,
                )
                items.append(carve_item)

            return items

        def _on_convert_subtree(
            self,
            _menu_item,
            path: str,
            fobj: object,
            restore_local: bool,
        ) -> None:
            def _worker() -> None:
                cfg = resolve_runtime_config()
                ok, msg = convert_subtree_mode(cfg["socket_path"], path, restore_local, timeout=120.0)
                _CACHE.invalidate(path)
                _invalidate_file_info_on_main_loop(fobj)
                name = os.path.basename(path.rstrip("/")) or path
                if ok:
                    title = "Kept Offline" if restore_local else "Made Online-Only"
                    _notify_desktop(title, f"'{name}': {msg}", is_error=False)
                else:
                    title = "Could Not Keep Offline" if restore_local else "Could Not Make Online-Only"
                    _notify_desktop(title, f"'{name}': {msg}", is_error=True)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_set_pinned(
            self,
            _menu_item,
            targets: Iterable[Tuple[str, object]],
            pinned: bool,
        ) -> None:
            target_list = list(targets)

            def _worker() -> None:
                cfg = resolve_runtime_config()
                ok_count = 0
                errors: List[str] = []
                for path, fobj in target_list:
                    ok, msg, _ = set_path_pinned(cfg["socket_path"], path, pinned, timeout=120.0)
                    _CACHE.invalidate(path)
                    _invalidate_file_info_on_main_loop(fobj)
                    if ok:
                        ok_count += 1
                    else:
                        errors.append(msg)
                if errors:
                    title = "Could Not Keep Offline" if pinned else "Could Not Make Online-Only"
                    if ok_count:
                        body = f"Updated {ok_count} item(s), but {len(errors)} failed: {errors[0]}"
                    else:
                        body = errors[0]
                    _notify_desktop(title, body, is_error=True)
                elif ok_count:
                    title = "Kept Offline" if pinned else "Made Online-Only"
                    body = (
                        f"Updated {ok_count} items."
                        if ok_count > 1
                        else f"Updated '{os.path.basename(target_list[0][0].rstrip('/')) or target_list[0][0]}'."
                    )
                    _notify_desktop(title, body, is_error=False)

            threading.Thread(target=_worker, daemon=True).start()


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
        clear_gio_emblems(args.clear_gio_emblems)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
