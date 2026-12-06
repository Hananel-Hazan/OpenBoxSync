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

STAGE_DIR=""
cleanup_staging() {
  [ -n "$STAGE_DIR" ] && rm -rf "$STAGE_DIR" || true
}
trap cleanup_staging EXIT

usage() {
  cat <<'EOF'
Usage: ./scripts/build-headless-tarball.sh [--arch x86_64|aarch64] [--target <RUST_TRIPLE>]

Builds a standalone headless server archive (`dist/openboxsync-headless-<arch>.tar.gz` + `.sha256`)
containing ONLY the minimal-glibc `openboxsync` daemon/CLI binary (zero GUI, zero libfuse2, zero D-Bus C libs).

Options:
  --arch <ARCH>       Target architecture: x86_64 or aarch64 (default: host uname -m)
  --target <TRIPLE>   Explicit Rust target triple (default: native for host arch, or <arch>-unknown-linux-gnu when cross-compiling)
  -h, --help          Show this help message
EOF
}

normalize_arch() {
  case "$1" in
    x86_64|amd64) echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *)
      echo "ERROR: unsupported architecture '$1' (expected x86_64 or aarch64)" >&2
      exit 1
      ;;
  esac
}

HOST_ARCH="$(normalize_arch "$(uname -m)")"
ARCH=""
TARGET=""

while [ $# -gt 0 ]; do
  case "$1" in
    --arch)
      if [ $# -lt 2 ]; then
        echo "ERROR: --arch requires a value (x86_64 or aarch64)" >&2
        exit 1
      fi
      ARCH="$(normalize_arch "$2")"
      shift 2
      ;;
    --arch=*)
      ARCH="$(normalize_arch "${1#*=}")"
      shift
      ;;
    --target)
      if [ $# -lt 2 ]; then
        echo "ERROR: --target requires a Rust target triple" >&2
        exit 1
      fi
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      TARGET="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ -z "$ARCH" ]; then
  if [ -n "$TARGET" ]; then
    case "$TARGET" in
      x86_64-*) ARCH="x86_64" ;;
      aarch64-*) ARCH="aarch64" ;;
      *)
        echo "ERROR: cannot infer --arch from --target '$TARGET'; pass --arch x86_64|aarch64 explicitly" >&2
        exit 1
        ;;
    esac
  else
    ARCH="$HOST_ARCH"
  fi
fi

if [ -z "$TARGET" ] && [ "$ARCH" != "$HOST_ARCH" ]; then
  TARGET="${ARCH}-unknown-linux-gnu"
fi

REQUIRED_TOOLS=(cargo readelf tar gzip sha256sum)
if [ "$ARCH" = "$HOST_ARCH" ]; then
  REQUIRED_TOOLS+=(ldd)
fi
for cmd in "${REQUIRED_TOOLS[@]}"; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool '$cmd' not found on PATH" >&2
    exit 1
  fi
done

case "$ARCH" in
  x86_64)
    EXPECTED_ELF_MACHINE="Advanced Micro Devices X86-64"
    STRIP_CANDIDATES=(strip x86_64-linux-gnu-strip)
    ;;
  aarch64)
    EXPECTED_ELF_MACHINE="AArch64"
    if [ "$ARCH" = "$HOST_ARCH" ]; then
      STRIP_CANDIDATES=(strip aarch64-linux-gnu-strip)
    else
      STRIP_CANDIDATES=(aarch64-linux-gnu-strip)
    fi
    ;;
esac

if [ "$ARCH" != "$HOST_ARCH" ]; then
  export PKG_CONFIG_ALLOW_CROSS="${PKG_CONFIG_ALLOW_CROSS:-0}"
  if [ "$ARCH" = "aarch64" ] && [ "${TARGET:-}" = "aarch64-unknown-linux-gnu" ]; then
    if [ -z "${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-}" ]; then
      if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        echo "ERROR: cross-compiling for aarch64 requires 'aarch64-linux-gnu-gcc' (install gcc-aarch64-linux-gnu libc6-dev-arm64-cross)" >&2
        exit 1
      fi
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="aarch64-linux-gnu-gcc"
    fi
    export CC_aarch64_unknown_linux_gnu="${CC_aarch64_unknown_linux_gnu:-$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER}"
  elif [ "$ARCH" = "x86_64" ] && [ "${TARGET:-}" = "x86_64-unknown-linux-gnu" ]; then
    if [ -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-}" ]; then
      if ! command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; then
        echo "ERROR: cross-compiling for x86_64 requires 'x86_64-linux-gnu-gcc'" >&2
        exit 1
      fi
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="x86_64-linux-gnu-gcc"
    fi
    export CC_x86_64_unknown_linux_gnu="${CC_x86_64_unknown_linux_gnu:-$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER}"
  fi
fi

CARGO_BUILD_ARGS=(--release -p openboxsync-daemon --bin openboxsync)
if [ -n "$TARGET" ]; then
  CARGO_BUILD_ARGS+=(--target "$TARGET")
  BIN_DIR="$ROOT_DIR/target/$TARGET/release"
  echo "==> Building standalone headless openboxsync binary for arch=$ARCH (target=$TARGET)..."
else
  BIN_DIR="$ROOT_DIR/target/release"
  echo "==> Building native standalone headless openboxsync binary for arch=$ARCH..."
fi

cargo build "${CARGO_BUILD_ARGS[@]}"

DAEMON_BIN="$BIN_DIR/openboxsync"
if [ ! -x "$DAEMON_BIN" ]; then
  echo "ERROR: expected release binary missing at $DAEMON_BIN" >&2
  exit 1
fi

HDR="$(LC_ALL=C readelf -h "$DAEMON_BIN")"
if ! echo "$HDR" | grep -Fq "Machine:                           $EXPECTED_ELF_MACHINE"; then
  echo "ERROR: openboxsync ($DAEMON_BIN) ELF machine does not match expected '$EXPECTED_ELF_MACHINE' for --arch $ARCH" >&2
  echo "$HDR" | grep -E 'Class:|Machine:' >&2 || true
  exit 1
fi

FORBIDDEN_LINK_REGEX='(wayland|X11|libGL|libEGL|vulkan|gtk|qt|xcb|xkb|libdbus|libssl|libcrypto|libfuse)'
ALLOWED_NEEDED_REGEX='^(libc\.so\.[0-9]+|libm\.so\.[0-9]+|libgcc_s\.so\.[0-9]+|libpthread\.so\.[0-9]+|libdl\.so\.[0-9]+|librt\.so\.[0-9]+|ld-linux(-x86-64|-aarch64)?\.so\.[0-9]+)$'

echo "==> Verifying standalone headless ELF DT_NEEDED link gate (readelf -d)..."
DAEMON_NEEDED="$(LC_ALL=C readelf -d "$DAEMON_BIN" | grep '(NEEDED)' || true)"
if [ -z "$DAEMON_NEEDED" ]; then
  echo "ERROR: readelf -d found no DT_NEEDED entries on $DAEMON_BIN" >&2
  exit 1
fi
echo "$DAEMON_NEEDED"
if echo "$DAEMON_NEEDED" | grep -Eqi "$FORBIDDEN_LINK_REGEX"; then
  echo "ERROR: openboxsync binary DT_NEEDED links forbidden GUI/GPU/libdbus/OpenSSL/libfuse libraries!" >&2
  exit 1
fi

while IFS= read -r needed_so; do
  [ -z "$needed_so" ] && continue
  if ! echo "$needed_so" | grep -Eq "$ALLOWED_NEEDED_REGEX"; then
    echo "ERROR: openboxsync binary has unexpected DT_NEEDED library '$needed_so' outside minimal glibc runtime allowlist!" >&2
    exit 1
  fi
done < <(echo "$DAEMON_NEEDED" | sed -n 's/.*Shared library: \[\(.*\)\].*/\1/p')

if [ "$ARCH" = "$HOST_ARCH" ]; then
  echo "==> Verifying standalone headless transitive link gate (native ldd)..."
  DAEMON_LDD="$(LC_ALL=C ldd "$DAEMON_BIN")"
  echo "$DAEMON_LDD"
  if echo "$DAEMON_LDD" | grep -Eqi "$FORBIDDEN_LINK_REGEX"; then
    echo "ERROR: openboxsync binary transitively links forbidden GUI/GPU/libdbus/OpenSSL/libfuse libraries!" >&2
    exit 1
  fi
fi

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/openboxsync-headless-XXXXXX")"
PKG_NAME="openboxsync-headless-${ARCH}"
PKG_STAGE="$STAGE_DIR/$PKG_NAME"
mkdir -p "$PKG_STAGE"

cp -f "$DAEMON_BIN" "$PKG_STAGE/openboxsync"
chmod 0755 "$PKG_STAGE/openboxsync"

for strip_cmd in "${STRIP_CANDIDATES[@]}"; do
  if command -v "$strip_cmd" >/dev/null 2>&1; then
    "$strip_cmd" --strip-unneeded "$PKG_STAGE/openboxsync" || true
    break
  fi
done

cp -f "$ROOT_DIR/LICENSE" "$PKG_STAGE/LICENSE"
cp -f "$ROOT_DIR/README.md" "$PKG_STAGE/README.md"
if [ -f "$ROOT_DIR/docs/HEADLESS-LINUX.md" ]; then
  cp -f "$ROOT_DIR/docs/HEADLESS-LINUX.md" "$PKG_STAGE/HEADLESS-LINUX.md"
fi
chmod 0644 "$PKG_STAGE/LICENSE" "$PKG_STAGE/README.md"
[ -f "$PKG_STAGE/HEADLESS-LINUX.md" ] && chmod 0644 "$PKG_STAGE/HEADLESS-LINUX.md"

DIST_DIR="$ROOT_DIR/dist"
mkdir -p "$DIST_DIR"
TARBALL_FILENAME="${PKG_NAME}.tar.gz"
OUT_TARBALL="$DIST_DIR/$TARBALL_FILENAME"
OUT_SHA256="${OUT_TARBALL}.sha256"

rm -f "$OUT_TARBALL" "$OUT_SHA256"
tar -C "$STAGE_DIR" --owner=0 --group=0 -czf "$OUT_TARBALL" "$PKG_NAME"

rm -rf "$STAGE_DIR"
STAGE_DIR=""

(
  cd "$DIST_DIR"
  sha256sum "$TARBALL_FILENAME" > "${TARBALL_FILENAME}.sha256"
  sha256sum -c "${TARBALL_FILENAME}.sha256" >/dev/null
)

if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT_DIR/scripts/prune-build-cache.py" ]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT_DIR/scripts/prune-build-cache.py" "$ROOT_DIR/target"
fi

echo "==> Built standalone headless archive: $OUT_TARBALL"
ls -lh "$OUT_TARBALL" "$OUT_SHA256"
cat "$OUT_SHA256"
