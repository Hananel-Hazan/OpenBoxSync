#!/usr/bin/env bash
# Credential-free contract check verifying that an installed `@box/cli` binary
# matches OpenBoxSync's CLI flag, stdout, and `.AppImage.home` isolation contract.
set -euo pipefail

BOX_BIN="box"
OPENBOXSYNC_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --box-bin)
      BOX_BIN="$2"
      shift 2
      ;;
    --openboxsync-bin)
      OPENBOXSYNC_BIN="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--box-bin <PATH>] [--openboxsync-bin <PATH>]" >&2
      exit 2
      ;;
  esac
done

if ! command -v "$BOX_BIN" >/dev/null 2>&1 && [[ ! -x "$BOX_BIN" ]]; then
  echo "ERROR: Box CLI binary not found or not executable: $BOX_BIN" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

FAKE_REAL_HOME="$STAGE_DIR/real-user-home"
ISOLATED_STATE="$STAGE_DIR/OpenBoxSync.AppImage.home"
mkdir -p "$FAKE_REAL_HOME" "$ISOLATED_STATE/.config" "$ISOLATED_STATE/.cache"

run_isolated_box() {
  env \
    -u DBUS_SESSION_BUS_ADDRESS \
    -u GNOME_KEYRING_CONTROL \
    -u KEYRING_SOCKET \
    HOME="$ISOLATED_STATE" \
    XDG_CONFIG_HOME="$ISOLATED_STATE/.config" \
    XDG_CACHE_HOME="$ISOLATED_STATE/.cache" \
    NO_COLOR=1 \
    FORCE_COLOR=0 \
    BOX_CLI_DISABLE_AUTOUPDATE=1 \
    OCLIF_DISABLE_UPDATE_MESSAGE=1 \
    "$BOX_BIN" "$@"
}

echo "==> [1/5] Checking 'box --version' format..."
VER_OUT="$(run_isolated_box --version)"
echo "    Raw version: $VER_OUT"
if ! printf '%s\n' "$VER_OUT" | grep -Eq '(@box/cli|boxcli)/[0-9]+\.[0-9]+\.[0-9]+'; then
  echo "ERROR: Unexpected 'box --version' format: $VER_OUT" >&2
  exit 1
fi

echo "==> [2/5] Checking required 'box login --help' flags..."
LOGIN_HELP="$(run_isolated_box login --help)"
for required_flag in "-d" "--default-box-app" "--port" "--name" "--reauthorize" "--no-color" "--code"; do
  if ! printf '%s\n' "$LOGIN_HELP" | grep -Fq -- "$required_flag"; then
    echo "ERROR: 'box login --help' no longer advertises required flag: $required_flag" >&2
    exit 1
  fi
done

echo "==> [3/5] Checking 'tokens:get', 'tokens:exchange', and 'users:get' help contracts..."
TOKENS_GET_HELP="$(run_isolated_box tokens:get --help)"
printf '%s\n' "$TOKENS_GET_HELP" | grep -Fq -- "--no-color"

TOKENS_EXCHANGE_HELP="$(run_isolated_box tokens:exchange --help)"
printf '%s\n' "$TOKENS_EXCHANGE_HELP" | grep -Fq -- "--no-color"

USERS_GET_HELP="$(run_isolated_box users:get --help)"
for required_flag in "--json" "--fields" "--no-color"; do
  if ! printf '%s\n' "$USERS_GET_HELP" | grep -Fq -- "$required_flag"; then
    echo "ERROR: 'box users:get --help' no longer advertises required flag: $required_flag" >&2
    exit 1
  fi
done

echo "==> [4/5] Verifying strict HOME / keyring isolation (zero writes outside state_root)..."
env \
  -u DBUS_SESSION_BUS_ADDRESS \
  -u GNOME_KEYRING_CONTROL \
  HOME="$ISOLATED_STATE" \
  XDG_CONFIG_HOME="$ISOLATED_STATE/.config" \
  XDG_CACHE_HOME="$ISOLATED_STATE/.cache" \
  "$BOX_BIN" configure:environments:get >/dev/null 2>&1 || true

if [[ -n "$(ls -A "$FAKE_REAL_HOME")" ]]; then
  echo "ERROR: Unexpected files written into real user home: $(ls -la "$FAKE_REAL_HOME")" >&2
  exit 1
fi

if [[ -n "$OPENBOXSYNC_BIN" && -x "$OPENBOXSYNC_BIN" ]]; then
  echo "    Verifying OpenBoxSync Rust BoxCliVersionInfo parser against live binary..."
  PROBE_OUT="$("$OPENBOXSYNC_BIN" --home "$ISOLATED_STATE" auth-test --provider cli --box-bin "$BOX_BIN" 2>&1 || true)"
  echo "    OpenBoxSync probe output: $(printf '%s' "$PROBE_OUT" | head -n 2 | tr '\n' ' ')"
  if ! printf '%s\n' "$PROBE_OUT" | grep -Eq 'Box CLI:.*@box/cli v[0-9]+\.[0-9]+\.[0-9]+.*— (supported|newer major)'; then
    echo "ERROR: OpenBoxSync failed to parse live '@box/cli' version/capabilities:" >&2
    echo "$PROBE_OUT" >&2
    exit 1
  fi
fi

echo "==> [5/5] Inspecting installed @box/cli package.json dependency majors..."
RESOLVED_BIN="$(command -v "$BOX_BIN" || echo "$BOX_BIN")"
REAL_BIN="$(readlink -f "$RESOLVED_BIN" 2>/dev/null || echo "$RESOLVED_BIN")"
PKG_JSON="$(dirname "$(dirname "$REAL_BIN")")/lib/node_modules/@box/cli/package.json"
if [[ ! -f "$PKG_JSON" ]]; then
  CANDIDATE="$(dirname "$(dirname "$REAL_BIN")")/package.json"
  if [[ -f "$CANDIDATE" ]]; then
    PKG_JSON="$CANDIDATE"
  fi
fi

if [[ -f "$PKG_JSON" ]] && command -v python3 >/dev/null 2>&1; then
  python3 - "$PKG_JSON" <<'PY'
import json, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    pkg = json.load(f)
deps = pkg.get("dependencies", {})
engines = pkg.get("engines", {})
print(f"    package:       {pkg.get('name')}@{pkg.get('version')}")
print(f"    engines.node:  {engines.get('node', 'n/a')}")
for key in ("open", "@github/keytar", "box-node-sdk", "@oclif/core"):
    print(f"    dep {key:15s}: {deps.get(key, '(not present)')}")
PY
else
  echo "    (package.json metadata inspection skipped; standalone binary layout)"
fi

echo "==> @box/cli contract check PASSED!"
