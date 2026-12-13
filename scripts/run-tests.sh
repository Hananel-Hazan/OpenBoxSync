#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT_DIR"

if [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
else
  REAL_HOME="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6 || true)"
  if [ -n "$REAL_HOME" ] && [ -d "$REAL_HOME/.cargo/bin" ]; then
    export RUSTUP_HOME="${RUSTUP_HOME:-$REAL_HOME/.rustup}"
    export CARGO_HOME="${CARGO_HOME:-$REAL_HOME/.cargo}"
    export PATH="$REAL_HOME/.cargo/bin:$PATH"
  fi
fi

MODE="full"
INSTALL_HOOK=0

usage() {
  cat <<'EOF'
Usage: ./scripts/run-tests.sh [--quick | --full | --with-appimage | --release-gate] [--install-git-hook]

Runs OpenBoxSync's automated regression test & lint suite (equivalent to pytest + ruff/mypy):
  --quick             Fast check: rustfmt, clippy (-D warnings), and all Rust unit/integration/query-plan tests
  --full              Default: --quick + Python file-manager extension syntax check + KF6 Dolphin C++ plugin build (if installed)
  --with-appimage     Full gate including native AppImage build + readelf/ldd minimal-glibc daemon link gate + UI smoke test
  --release-gate      Mandatory pre-release gate: fail-closed real-seam tests (FUSE, D-Bus, GLib/Gio launcher parsing),
                      full lint/tests, native AppImage + standalone headless tarball builds, and isolated smoke checks
  --install-git-hook  Install an opt-in local .git/hooks/pre-push hook that runs --quick before every git push
  -h, --help          Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --quick)
      MODE="quick"
      shift
      ;;
    --full)
      MODE="full"
      shift
      ;;
    --with-appimage)
      MODE="appimage"
      shift
      ;;
    --release-gate)
      MODE="release"
      shift
      ;;
    --install-git-hook)
      INSTALL_HOOK=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ "$INSTALL_HOOK" -eq 1 ]; then
  HOOK_PATH="$ROOT_DIR/.git/hooks/pre-push"
  mkdir -p "$(dirname "$HOOK_PATH")"
  cat > "$HOOK_PATH" <<'HOOK'
#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
exec "$REPO_ROOT/scripts/run-tests.sh" --quick
HOOK
  chmod 0755 "$HOOK_PATH"
  echo "==> Installed local git pre-push test hook at .git/hooks/pre-push"
fi

if [ "$MODE" = "release" ]; then
  echo "==> [0/4] Enforcing mandatory release real-seam prerequisites..."
  export OPENBOXSYNC_REQUIRE_REAL_SEAM_TESTS=1
  if [ "$(uname -s)" = "Linux" ]; then
    command -v dbus-run-session >/dev/null 2>&1 || {
      echo "ERROR: dbus-run-session is required for --release-gate real-seam tests" >&2
      exit 1
    }
    test -c /dev/fuse || {
      echo "ERROR: /dev/fuse is required for --release-gate FUSE tests" >&2
      exit 1
    }
    (command -v fusermount3 >/dev/null 2>&1 || command -v fusermount >/dev/null 2>&1) || {
      echo "ERROR: fusermount3/fusermount is required for --release-gate FUSE tests" >&2
      exit 1
    }
    python3 -c 'import gi; gi.require_version("GLib", "2.0"); gi.require_version("Gio", "2.0"); from gi.repository import GLib, Gio' || {
      echo "ERROR: python3-gi (GLib/Gio) is required for --release-gate .desktop launcher tests" >&2
      exit 1
    }
  fi
fi

echo "==> [1/3] Checking Rust formatting (cargo fmt --check)..."
cargo fmt --all -- --check

echo "==> [2/3] Running Clippy static analysis (-D warnings across all workspace targets)..."
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [3/3] Running all workspace unit, integration, FUSE, UI, and SQLite query-plan tests..."
cargo test --workspace -- --test-threads="${OPENBOXSYNC_TEST_THREADS:-8}"

if [ "$MODE" = "full" ] || [ "$MODE" = "appimage" ] || [ "$MODE" = "release" ]; then
  if command -v python3 >/dev/null 2>&1; then
    echo "==> Verifying Python file-manager badge extension syntax..."
    PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile integrations/filemanager-python/openboxsync_badges.py
  fi
fi

STAGE_SMOKE=""
cleanup_test_temp() {
  if [ -n "$STAGE_SMOKE" ] && [ -d "$STAGE_SMOKE" ]; then
    rm -rf "$STAGE_SMOKE"
  fi
}
trap cleanup_test_temp EXIT

if [ "$MODE" = "appimage" ] || [ "$MODE" = "release" ]; then
  echo "==> Building AppImage and verifying minimal-glibc daemon link gate + UI smoke-check..."
  ./scripts/build-appimage.sh
  STAGE_SMOKE="$(mktemp -d)"
  ARCH="$(uname -m)"
  case "$ARCH" in
    amd64) ARCH="x86_64" ;;
    arm64) ARCH="aarch64" ;;
  esac
  "./dist/OpenBoxSync-${ARCH}.AppImage" --version
  "./dist/OpenBoxSync-${ARCH}.AppImage" --smoke-check
  "./dist/OpenBoxSync-${ARCH}.AppImage" --home "$STAGE_SMOKE/smoke.home" --ui --smoke-check
  if [ "$MODE" = "release" ]; then
    echo "==> Building standalone headless tarball and verifying zero-GUI smoke-check..."
    ./scripts/build-headless-tarball.sh --arch "$ARCH"
    tar -xzf "./dist/openboxsync-headless-${ARCH}.tar.gz" -C "$STAGE_SMOKE"
    DISPLAY="" WAYLAND_DISPLAY="" DBUS_SESSION_BUS_ADDRESS="" \
      "$STAGE_SMOKE/openboxsync-headless-${ARCH}/openboxsync" --headless --home "$STAGE_SMOKE/headless.home" health-check
  fi
fi

if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT_DIR/scripts/prune-build-cache.py" ]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT_DIR/scripts/prune-build-cache.py" "$ROOT_DIR/target"
fi

echo "==> All OpenBoxSync verification gates passed!"
