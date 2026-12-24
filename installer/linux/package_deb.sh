#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <tarball-or-dir> <output.deb>" >&2
    exit 1
fi

SRC="$1"
OUT_DEB="$2"
VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

STAGE="$WORK/pkg"
mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/ent8" "$STAGE/usr/bin" \
         "$STAGE/usr/share/applications" "$STAGE/usr/share/icons/hicolor/512x512/apps"

if [ -d "$SRC" ]; then
    cp -a "$SRC"/. "$STAGE/opt/ent8/"
else
    mkdir -p "$WORK/extract"
    tar -xzf "$SRC" -C "$WORK/extract"
    ROOT_DIR="$(find "$WORK/extract" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    cp -a "$ROOT_DIR"/. "$STAGE/opt/ent8/"
fi

chmod 0755 "$STAGE/opt/ent8/ent8"
if [ -f "$STAGE/opt/ent8/bin/ent8" ]; then
    chmod 0755 "$STAGE/opt/ent8/bin/ent8"
fi
ln -s /opt/ent8/ent8 "$STAGE/usr/bin/ent8"
cp "$SCRIPT_DIR/ent8.desktop" "$STAGE/usr/share/applications/ent8.desktop"
chmod 0644 "$STAGE/usr/share/applications/ent8.desktop"
cp "$STAGE/opt/ent8/ent8.png" "$STAGE/usr/share/icons/hicolor/512x512/apps/ent8.png"
chmod 0644 "$STAGE/usr/share/icons/hicolor/512x512/apps/ent8.png"

INSTALLED_KB="$(du -sk "$STAGE/opt" "$STAGE/usr" | awk '{s+=$1} END {print s}')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ent8
Version: ${VERSION}
Section: devel
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Maintainer: x86byte <https://github.com/x86byte/ent8>
Homepage: https://github.com/x86byte/ent8
Depends: libc6 (>= 2.35), libstdc++6, libgcc-s1, libgomp1, libglib2.0-0t64 | libglib2.0-0, libfontconfig1, libfreetype6, libdbus-1-3, libx11-6, libx11-xcb1, libxcb1, libsm6, libice6, libegl1, libgl1, libglx0, libopengl0, libwayland-client0, libwayland-cursor0, libwayland-egl1, zlib1g
Description: Bin2Bin Windows PE x64/x86 software protector (GUI and CLI)
 Protects Windows PE executables, DLLs, and drivers (x64 and x86) directly
 from compiled binaries. Bundles the Qt6 desktop GUI and command-line tool
 in a single executable (/opt/ent8/bin/ent8 via /opt/ent8/ent8 wrapper,
 symlinked at /usr/bin/ent8). Built against glibc 2.35.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    rm -f /usr/share/applications/ent8.desktop
fi
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"

chmod 0755 "$STAGE/DEBIAN"
chmod 0644 "$STAGE/DEBIAN/control"

dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
