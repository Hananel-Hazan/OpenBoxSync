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

KF6_STAGE=""
APPDIR_STAGE=""
SQUASHFS_FILE=""
RUNTIME_TMP=""
cleanup_build_staging() {
  [ -n "$KF6_STAGE" ] && rm -rf "$KF6_STAGE" || true
  [ -n "$APPDIR_STAGE" ] && rm -rf "$APPDIR_STAGE" || true
  [ -n "$SQUASHFS_FILE" ] && rm -f "$SQUASHFS_FILE" || true
  [ -n "$RUNTIME_TMP" ] && rm -f "$RUNTIME_TMP" || true
}
trap cleanup_build_staging EXIT

usage() {
  cat <<'EOF'
Usage: ./scripts/build-appimage.sh [--arch x86_64|aarch64] [--target <RUST_TRIPLE>] [--dolphin-plugin-so <PATH>] [--skip-dolphin-plugin]

Options:
  --arch <ARCH>               Target AppImage architecture: x86_64 or aarch64 (default: host uname -m)
  --target <TRIPLE>           Explicit Rust target triple (default: native for host arch, or <arch>-unknown-linux-gnu when cross-compiling)
  --dolphin-plugin-so <PATH>  Explicit prebuilt openboxsync-dolphin-badges.so KF6 plugin to bundle
  --skip-dolphin-plugin       Do not compile/bundle openboxsync-dolphin-badges.so even if KF6 dev headers are installed
  -h, --help                  Show this help message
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
DOLPHIN_PLUGIN_SO=""
SKIP_DOLPHIN_PLUGIN=0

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
    --dolphin-plugin-so)
      if [ $# -lt 2 ]; then
        echo "ERROR: --dolphin-plugin-so requires a path" >&2
        exit 1
      fi
      DOLPHIN_PLUGIN_SO="$2"
      shift 2
      ;;
    --dolphin-plugin-so=*)
      DOLPHIN_PLUGIN_SO="${1#*=}"
      shift
      ;;
    --skip-dolphin-plugin)
      SKIP_DOLPHIN_PLUGIN=1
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

REQUIRED_TOOLS=(cargo readelf mksquashfs curl sha256sum)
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
    ;;
  aarch64)
    EXPECTED_ELF_MACHINE="AArch64"
    ;;
esac

# Auto-configure standard GNU cross-toolchain env vars when cross-compiling.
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

CARGO_TARGET_ARGS=()
if [ -n "$TARGET" ]; then
  CARGO_TARGET_ARGS+=(--target "$TARGET")
  BIN_DIR="$ROOT_DIR/target/$TARGET/release"
  echo "==> Building release binaries for arch=$ARCH (target=$TARGET)..."
else
  BIN_DIR="$ROOT_DIR/target/release"
  echo "==> Building native release binaries for arch=$ARCH..."
fi

# Build UI first and daemon second in separate Cargo invocations so the daemon binary never
# inherits unified GUI crate features and stays the newest cached generation for
# `scripts/build-headless-tarball.sh` (avoiding a duplicate full LTO rebuild).
cargo build --release "${CARGO_TARGET_ARGS[@]}" -p openboxsync-ui --bin openboxsync-ui
cargo build --release "${CARGO_TARGET_ARGS[@]}" -p openboxsync-daemon --bin openboxsync

DAEMON_BIN="$BIN_DIR/openboxsync"
UI_BIN="$BIN_DIR/openboxsync-ui"

if [ ! -x "$DAEMON_BIN" ] || [ ! -x "$UI_BIN" ]; then
  echo "ERROR: expected release binaries missing under $BIN_DIR" >&2
  exit 1
fi

verify_elf_machine() {
  local bin_path="$1"
  local label="$2"
  local hdr
  hdr="$(LC_ALL=C readelf -h "$bin_path")"
  if ! echo "$hdr" | grep -Fq "Machine:                           $EXPECTED_ELF_MACHINE"; then
    echo "ERROR: $label ($bin_path) ELF machine does not match expected '$EXPECTED_ELF_MACHINE' for --arch $ARCH" >&2
    echo "$hdr" | grep -E 'Class:|Machine:' >&2 || true
    exit 1
  fi
}

verify_elf_machine "$DAEMON_BIN" "openboxsync"
verify_elf_machine "$UI_BIN" "openboxsync-ui"

FORBIDDEN_LINK_REGEX='(wayland|X11|libGL|libEGL|vulkan|gtk|qt|xcb|xkb|libdbus|libssl|libcrypto|libfuse)'
ALLOWED_NEEDED_REGEX='^(libc\.so\.[0-9]+|libm\.so\.[0-9]+|libgcc_s\.so\.[0-9]+|libpthread\.so\.[0-9]+|libdl\.so\.[0-9]+|librt\.so\.[0-9]+|ld-linux(-x86-64|-aarch64)?\.so\.[0-9]+)$'

echo "==> Verifying headless daemon ELF DT_NEEDED link gate (readelf -d)..."
DAEMON_NEEDED="$(LC_ALL=C readelf -d "$DAEMON_BIN" | grep '(NEEDED)' || true)"
if [ -z "$DAEMON_NEEDED" ]; then
  echo "ERROR: readelf -d found no DT_NEEDED entries on $DAEMON_BIN (unexpected binary format)" >&2
  exit 1
fi
echo "$DAEMON_NEEDED"
if echo "$DAEMON_NEEDED" | grep -Eqi "$FORBIDDEN_LINK_REGEX"; then
  echo "ERROR: openboxsync daemon binary DT_NEEDED links forbidden GUI/GPU/libdbus/OpenSSL/libfuse libraries!" >&2
  exit 1
fi

while IFS= read -r needed_so; do
  [ -z "$needed_so" ] && continue
  if ! echo "$needed_so" | grep -Eq "$ALLOWED_NEEDED_REGEX"; then
    echo "ERROR: openboxsync daemon binary has unexpected DT_NEEDED library '$needed_so' outside minimal glibc runtime allowlist!" >&2
    exit 1
  fi
done < <(echo "$DAEMON_NEEDED" | sed -n 's/.*Shared library: \[\(.*\)\].*/\1/p')

if [ "$ARCH" = "$HOST_ARCH" ]; then
  echo "==> Verifying headless daemon transitive link gate (native ldd)..."
  DAEMON_LDD="$(LC_ALL=C ldd "$DAEMON_BIN")"
  echo "$DAEMON_LDD"
  if echo "$DAEMON_LDD" | grep -Eqi "$FORBIDDEN_LINK_REGEX"; then
    echo "ERROR: openboxsync daemon binary transitively links forbidden GUI/GPU/libdbus/OpenSSL/libfuse libraries!" >&2
    exit 1
  fi
else
  echo "==> Cross-architecture build ($HOST_ARCH -> $ARCH): skipping host ldd (DT_NEEDED allowlist verified via readelf -d)."
fi

APPDIR_STAGE="$ROOT_DIR/target/appimage/OpenBoxSync-${ARCH}.AppDir"
TOOLS_DIR="$ROOT_DIR/target/appimage/tools"
DIST_DIR="$ROOT_DIR/dist"
APPIMAGE_FILENAME="OpenBoxSync-${ARCH}.AppImage"
OUT_APPIMAGE="$DIST_DIR/$APPIMAGE_FILENAME"
OUT_SHA256="${OUT_APPIMAGE}.sha256"
RUNTIME_URL="https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-${ARCH}"

rm -rf "$APPDIR_STAGE"
mkdir -p \
  "$APPDIR_STAGE/usr/bin" \
  "$APPDIR_STAGE/usr/share/icons/hicolor/scalable/apps" \
  "$APPDIR_STAGE/usr/share/licenses/openboxsync" \
  "$APPDIR_STAGE/usr/share/openboxsync/integrations/dolphin-badges" \
  "$APPDIR_STAGE/usr/share/openboxsync/integrations/filemanager-python" \
  "$TOOLS_DIR" \
  "$DIST_DIR"

cp -f "$DAEMON_BIN" "$APPDIR_STAGE/usr/bin/openboxsync"
cp -f "$UI_BIN" "$APPDIR_STAGE/usr/bin/openboxsync-ui"
chmod 0755 "$APPDIR_STAGE/usr/bin/openboxsync" "$APPDIR_STAGE/usr/bin/openboxsync-ui"

cp -f "$ROOT_DIR/assets/openboxsync.desktop" "$APPDIR_STAGE/openboxsync.desktop"
cp -f "$ROOT_DIR/assets/openboxsync.svg" "$APPDIR_STAGE/openboxsync.svg"
cp -f "$ROOT_DIR/assets/openboxsync.svg" "$APPDIR_STAGE/usr/share/icons/hicolor/scalable/apps/openboxsync.svg"
cp -f "$ROOT_DIR/LICENSE" "$APPDIR_STAGE/usr/share/licenses/openboxsync/LICENSE"
cp -f "$ROOT_DIR/assets/fonts/OFL-1.1.txt" "$APPDIR_STAGE/usr/share/licenses/openboxsync/OFL-1.1-NotoSansHebrew.txt"
ln -sf "openboxsync.svg" "$APPDIR_STAGE/.DirIcon"

# Bundle opt-in file manager integration sources & Python helper (Dolphin, Nautilus, Nemo, Caja, Thunar).
cp -f \
  "$ROOT_DIR/integrations/dolphin-badges/CMakeLists.txt" \
  "$ROOT_DIR/integrations/dolphin-badges/openboxsync_dolphin_badges.h" \
  "$ROOT_DIR/integrations/dolphin-badges/openboxsync_dolphin_badges.cpp" \
  "$ROOT_DIR/integrations/dolphin-badges/openboxsync_dolphin_badges.json" \
  "$APPDIR_STAGE/usr/share/openboxsync/integrations/dolphin-badges/"
chmod 0644 "$APPDIR_STAGE/usr/share/openboxsync/integrations/dolphin-badges/"*

cp -f \
  "$ROOT_DIR/integrations/filemanager-python/openboxsync_badges.py" \
  "$APPDIR_STAGE/usr/share/openboxsync/integrations/filemanager-python/openboxsync_badges.py"
chmod 0755 "$APPDIR_STAGE/usr/share/openboxsync/integrations/filemanager-python/openboxsync_badges.py"

# Optionally bundle prebuilt or host-compiled KF6 Dolphin KOverlayIconPlugin (.so).
# Note: openboxsync itself never links Qt/KF6; Dolphin loads this opt-in plugin only when installed by the user.
if [ "$SKIP_DOLPHIN_PLUGIN" -eq 1 ]; then
  echo "==> Skipping optional KF6 Dolphin overlay plugin (.so) per --skip-dolphin-plugin."
elif [ -n "$DOLPHIN_PLUGIN_SO" ]; then
  if [ ! -f "$DOLPHIN_PLUGIN_SO" ]; then
    echo "ERROR: --dolphin-plugin-so '$DOLPHIN_PLUGIN_SO' does not exist" >&2
    exit 1
  fi
  verify_elf_machine "$DOLPHIN_PLUGIN_SO" "openboxsync-dolphin-badges.so"
  mkdir -p "$APPDIR_STAGE/usr/lib/openboxsync/kf6/overlayicon"
  cp -f "$DOLPHIN_PLUGIN_SO" "$APPDIR_STAGE/usr/lib/openboxsync/kf6/overlayicon/openboxsync-dolphin-badges.so"
  chmod 0755 "$APPDIR_STAGE/usr/lib/openboxsync/kf6/overlayicon/openboxsync-dolphin-badges.so"
  echo "==> Bundled explicit KF6 Dolphin overlay plugin: $DOLPHIN_PLUGIN_SO"
elif [ "$ARCH" = "$HOST_ARCH" ] \
  && command -v cmake >/dev/null 2>&1 \
  && { [ -f /usr/include/KF6/KIOCore/KOverlayIconPlugin ] || [ -f /usr/include/KF6/KIOCore/koverlayiconplugin.h ]; }; then
  echo "==> Detected host KF6 KIOCore headers + cmake; building optional openboxsync-dolphin-badges.so..."
  KF6_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/openboxsync-kf6-XXXXXX")"
  mkdir -p "$KF6_STAGE/src"
  cp -f \
    "$ROOT_DIR/integrations/dolphin-badges/CMakeLists.txt" \
    "$ROOT_DIR/integrations/dolphin-badges/openboxsync_dolphin_badges.h" \
    "$ROOT_DIR/integrations/dolphin-badges/openboxsync_dolphin_badges.cpp" \
    "$ROOT_DIR/integrations/dolphin-badges/openboxsync_dolphin_badges.json" \
    "$KF6_STAGE/src/"
  cmake -S "$KF6_STAGE/src" -B "$KF6_STAGE/build" -DCMAKE_BUILD_TYPE=Release >/dev/null
  cmake --build "$KF6_STAGE/build" --parallel >/dev/null
  BUILT_DOLPHIN_SO="$KF6_STAGE/build/bin/kf6/overlayicon/openboxsync-dolphin-badges.so"
  if [ ! -f "$BUILT_DOLPHIN_SO" ]; then
    rm -rf "$KF6_STAGE"
    echo "ERROR: CMake succeeded but '$BUILT_DOLPHIN_SO' was not produced" >&2
    exit 1
  fi
  verify_elf_machine "$BUILT_DOLPHIN_SO" "openboxsync-dolphin-badges.so"
  if command -v strip >/dev/null 2>&1; then
    strip --strip-unneeded "$BUILT_DOLPHIN_SO" || true
  fi
  mkdir -p "$APPDIR_STAGE/usr/lib/openboxsync/kf6/overlayicon"
  cp -f "$BUILT_DOLPHIN_SO" "$APPDIR_STAGE/usr/lib/openboxsync/kf6/overlayicon/openboxsync-dolphin-badges.so"
  chmod 0755 "$APPDIR_STAGE/usr/lib/openboxsync/kf6/overlayicon/openboxsync-dolphin-badges.so"
  rm -rf "$KF6_STAGE"
  echo "==> Built and bundled optional KF6 Dolphin overlay plugin (usr/lib/openboxsync/kf6/overlayicon/openboxsync-dolphin-badges.so)."
else
  echo "==> Optional KF6 Dolphin overlay plugin (.so) not built (cross-build or KF6KIO dev headers not installed); bundled integration sources & Python helper."
fi

cat > "$APPDIR_STAGE/AppRun" <<'EOF'
#!/bin/sh
set -eu
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export APPDIR="$HERE"
exec "$APPDIR/usr/bin/openboxsync" "$@"
EOF
chmod 0755 "$APPDIR_STAGE/AppRun"

RUNTIME_BIN="${APPIMAGE_RUNTIME:-$TOOLS_DIR/runtime-${ARCH}}"
if [ ! -f "$RUNTIME_BIN" ]; then
  echo "==> Downloading AppImage Type-2 runtime for $ARCH..."
  RUNTIME_TMP="${RUNTIME_BIN}.tmp"
  curl -fsSL -L -o "$RUNTIME_TMP" "$RUNTIME_URL"
  mv -f "$RUNTIME_TMP" "$RUNTIME_BIN"
  RUNTIME_TMP=""
fi
chmod 0755 "$RUNTIME_BIN"
verify_elf_machine "$RUNTIME_BIN" "AppImage Type-2 runtime ($ARCH)"

SQUASHFS_FILE="$ROOT_DIR/target/appimage/OpenBoxSync-${ARCH}.squashfs"
rm -f "$SQUASHFS_FILE" "$OUT_APPIMAGE" "$OUT_SHA256"

COMP_ARGS=(-comp gzip)
if mksquashfs -help 2>&1 | grep -q 'zstd'; then
  COMP_ARGS=(-comp zstd)
fi

echo "==> Creating squashfs (${COMP_ARGS[*]})..."
mksquashfs "$APPDIR_STAGE" "$SQUASHFS_FILE" "${COMP_ARGS[@]}" -root-owned -noappend >/dev/null

cat "$RUNTIME_BIN" "$SQUASHFS_FILE" > "$OUT_APPIMAGE"
chmod 0755 "$OUT_APPIMAGE"

rm -rf "$APPDIR_STAGE" "$SQUASHFS_FILE"
APPDIR_STAGE=""
SQUASHFS_FILE=""

(
  cd "$DIST_DIR"
  sha256sum "$APPIMAGE_FILENAME" > "${APPIMAGE_FILENAME}.sha256"
  sha256sum -c "${APPIMAGE_FILENAME}.sha256" >/dev/null
)

if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT_DIR/scripts/prune-build-cache.py" ]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT_DIR/scripts/prune-build-cache.py" "$ROOT_DIR/target"
fi

echo "==> Built AppImage: $OUT_APPIMAGE"
ls -lh "$OUT_APPIMAGE" "$OUT_SHA256"
cat "$OUT_SHA256"
