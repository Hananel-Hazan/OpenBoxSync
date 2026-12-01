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
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

MAX_IPC_BYTES = 1024 * 1024
MAX_BADGE_QUERY_PATHS = 512
XATTR_STATUS = "user.openboxsync.status"
EMBLEM_PREFIX = "emblem-openboxsync-"

STATUS_TO_EMBLEM: Dict[str, str] = {
    "online_only": "emblem-openboxsync-online-only",
    "offline": "emblem-openboxsync-offline",
    "partial_offline": "emblem-openboxsync-partial-offline",
    "syncing": "emblem-openboxsync-syncing",
    "error": "emblem-openboxsync-error",
}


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
    environ = env if env is not None else os.environ
    home = resolve_real_user_home(real_home)
    cfg_path = os.path.join(home, ".config", "openboxsync", "badges.json")

    file_cfg: Dict[str, str] = {}
    if os.path.isfile(cfg_path):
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
    return {
        "real_home": home,
        "socket_path": socket_path,
        "exec_path": exec_path,
    }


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


def query_path_badges(
    socket_path: str,
    paths: Sequence[str],
    timeout: float = 0.5,
) -> Dict[str, Dict[str, object]]:
    clean_paths = [os.path.normpath(p) for p in paths if p]
    if not clean_paths:
        return {}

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

    if all_ok and out:
        return out

    for path in clean_paths:
        if path in out:
            continue
        fb = _read_xattr_fallback(path)
        if fb is not None:
            out[path] = fb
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
        return False, "Blocked by unsynced local files"
    return False, str(resp.get("message") or "Operation failed")


class BadgeCache:
    """Bounded LRU/TTL cache avoiding repeated socket calls during folder scrolling."""

    def __init__(self, max_entries: int = 4096, ttl_secs: float = 2.0) -> None:
        self._max_entries = max(64, max_entries)
        self._ttl_secs = max(0.1, ttl_secs)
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

    def put_many(self, items: Dict[str, Dict[str, object]]) -> None:
        expires_at = time.monotonic() + self._ttl_secs
        with self._lock:
            for raw_path, data in items.items():
                norm = os.path.normpath(raw_path)
                self._entries[norm] = (expires_at, data)
                self._entries.move_to_end(norm)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def invalidate(self, path: Optional[str] = None) -> None:
        with self._lock:
            if path is None:
                self._entries.clear()
            else:
                norm = os.path.normpath(path)
                self._entries.pop(norm, None)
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
    _CACHE = BadgeCache()

    class OpenBoxSyncExtension(  # type: ignore[misc]
        _GOBJECT.GObject,
        _FM.InfoProvider,
        _FM.MenuProvider,
    ):
        def __init__(self) -> None:
            super().__init__()

        def update_file_info(self, file_info) -> None:  # noqa: ANN001
            local_path = _uri_to_local_path(file_info.get_uri())
            if not local_path:
                return
            entry = _CACHE.get(local_path)
            if entry is None:
                cfg = resolve_runtime_config()
                fetched = query_path_badges(cfg["socket_path"], [local_path], timeout=0.25)
                _CACHE.put_many(fetched)
                entry = fetched.get(os.path.normpath(local_path))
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
                _CACHE.put_many(
                    query_path_badges(cfg["socket_path"], missing, timeout=0.25)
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
                convert_subtree_mode(cfg["socket_path"], path, restore_local, timeout=120.0)
                _CACHE.invalidate(path)
                try:
                    fobj.invalidate_extension_info()  # type: ignore[attr-defined]
                except Exception:
                    pass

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
                for path, fobj in target_list:
                    set_path_pinned(cfg["socket_path"], path, pinned, timeout=30.0)
                    _CACHE.invalidate(path)
                    try:
                        fobj.invalidate_extension_info()
                    except Exception:
                        pass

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
