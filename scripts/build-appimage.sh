#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT_DIR"

if [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

for cmd in cargo ldd mksquashfs curl sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool '$cmd' not found on PATH" >&2
    exit 1
  fi
done

echo "==> Building release binaries (openboxsync + openboxsync-ui)..."
cargo build --release --workspace

DAEMON_BIN="$ROOT_DIR/target/release/openboxsync"
UI_BIN="$ROOT_DIR/target/release/openboxsync-ui"

if [ ! -x "$DAEMON_BIN" ] || [ ! -x "$UI_BIN" ]; then
  echo "ERROR: expected release binaries missing" >&2
  exit 1
fi

echo "==> Verifying headless daemon zero-GUI/GPU link invariant..."
DAEMON_LDD="$(ldd "$DAEMON_BIN")"
echo "$DAEMON_LDD"
if echo "$DAEMON_LDD" | grep -Eqi '(wayland|X11|libGL|libEGL|vulkan|gtk|qt|xcb|xkb|libdbus|libssl|libcrypto)'; then
  echo "ERROR: openboxsync daemon binary unexpectedly links GUI/GPU/libdbus/OpenSSL libraries!" >&2
  exit 1
fi

APPDIR_STAGE="$ROOT_DIR/target/appimage/OpenBoxSync.AppDir"
TOOLS_DIR="$ROOT_DIR/target/appimage/tools"
DIST_DIR="$ROOT_DIR/dist"
OUT_APPIMAGE="$DIST_DIR/OpenBoxSync-x86_64.AppImage"
RUNTIME_URL="https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64"

rm -rf "$APPDIR_STAGE"
mkdir -p \
  "$APPDIR_STAGE/usr/bin" \
  "$APPDIR_STAGE/usr/share/icons/hicolor/scalable/apps" \
  "$TOOLS_DIR" \
  "$DIST_DIR"

cp -f "$DAEMON_BIN" "$APPDIR_STAGE/usr/bin/openboxsync"
cp -f "$UI_BIN" "$APPDIR_STAGE/usr/bin/openboxsync-ui"
chmod 0755 "$APPDIR_STAGE/usr/bin/openboxsync" "$APPDIR_STAGE/usr/bin/openboxsync-ui"

cp -f "$ROOT_DIR/assets/openboxsync.desktop" "$APPDIR_STAGE/openboxsync.desktop"
cp -f "$ROOT_DIR/assets/openboxsync.svg" "$APPDIR_STAGE/openboxsync.svg"
cp -f "$ROOT_DIR/assets/openboxsync.svg" "$APPDIR_STAGE/usr/share/icons/hicolor/scalable/apps/openboxsync.svg"
ln -sf "openboxsync.svg" "$APPDIR_STAGE/.DirIcon"

cat > "$APPDIR_STAGE/AppRun" <<'EOF'
#!/bin/sh
set -eu
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export APPDIR="${APPDIR:-$HERE}"
exec "$APPDIR/usr/bin/openboxsync" "$@"
EOF
chmod 0755 "$APPDIR_STAGE/AppRun"

RUNTIME_BIN="${APPIMAGE_RUNTIME:-$TOOLS_DIR/runtime-x86_64}"
if [ ! -f "$RUNTIME_BIN" ]; then
  echo "==> Downloading AppImage Type-2 runtime..."
  curl -fsSL -L -o "${RUNTIME_BIN}.tmp" "$RUNTIME_URL"
  mv -f "${RUNTIME_BIN}.tmp" "$RUNTIME_BIN"
fi
chmod 0755 "$RUNTIME_BIN"

SQUASHFS_FILE="$ROOT_DIR/target/appimage/OpenBoxSync-x86_64.squashfs"
rm -f "$SQUASHFS_FILE" "$OUT_APPIMAGE"

COMP_ARGS=(-comp gzip)
if mksquashfs -help 2>&1 | grep -q 'zstd'; then
  COMP_ARGS=(-comp zstd)
fi

echo "==> Creating squashfs (${COMP_ARGS[*]})..."
mksquashfs "$APPDIR_STAGE" "$SQUASHFS_FILE" "${COMP_ARGS[@]}" -root-owned -noappend >/dev/null

cat "$RUNTIME_BIN" "$SQUASHFS_FILE" > "$OUT_APPIMAGE"
chmod 0755 "$OUT_APPIMAGE"

echo "==> Built AppImage: $OUT_APPIMAGE"
ls -lh "$OUT_APPIMAGE"
sha256sum "$OUT_APPIMAGE"
