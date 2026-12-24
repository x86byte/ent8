#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <bundle-dir> <runtime-x86_64> <output.AppImage>" >&2
    exit 1
fi

BUNDLE_DIR="$1"
RUNTIME="$2"
OUT_IMG="$3"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

APPDIR="$WORK/ent8.AppDir"
mkdir -p "$APPDIR"
cp -a "$BUNDLE_DIR"/. "$APPDIR/"

# AppRun invokes the unified wrapper script directly
ln -s ent8 "$APPDIR/AppRun"
cp "$SCRIPT_DIR/ent8.desktop" "$APPDIR/ent8.desktop"
sed -i 's|^Exec=.*|Exec=ent8 --gui %f|' "$APPDIR/ent8.desktop"
cp "$APPDIR/ent8.png" "$APPDIR/.DirIcon"

SQUASH="$WORK/ent8.squashfs"
mksquashfs "$APPDIR" "$SQUASH" -root-owned -noappend -comp zstd -Xcompression-level 19 -b 1M

cat "$RUNTIME" "$SQUASH" > "$OUT_IMG"
chmod 0755 "$OUT_IMG"
