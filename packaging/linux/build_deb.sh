#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 <version> <zipr_bin> <zipr_gui_bin> <out_deb>" >&2
  exit 1
fi

RAW_VERSION="$1"
ZIPR_BIN="$2"
ZIPR_GUI_BIN="$3"
OUT_DEB="$4"

DEB_VERSION="${RAW_VERSION#v}"
DEB_ARCH="${DEB_ARCH:-amd64}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ICON_SVG="${REPO_ROOT}/packaging/zipr.svg"

if [[ ! -f "$ZIPR_BIN" ]]; then
  echo "Error: zipr binary not found: ${ZIPR_BIN}" >&2
  exit 1
fi
if [[ ! -f "$ZIPR_GUI_BIN" ]]; then
  echo "Error: zipr-gui binary not found: ${ZIPR_GUI_BIN}" >&2
  exit 1
fi
if [[ ! -f "$ICON_SVG" ]]; then
  echo "Error: brand icon not found: ${ICON_SVG}" >&2
  exit 1
fi
if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "Error: dpkg-deb is required to build .deb packages." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PKG_DIR="${WORK_DIR}/pkg"
mkdir -p \
  "${PKG_DIR}/DEBIAN" \
  "${PKG_DIR}/usr/bin" \
  "${PKG_DIR}/usr/share/applications" \
  "${PKG_DIR}/usr/share/mime/packages" \
  "${PKG_DIR}/usr/share/icons/hicolor/scalable/apps"

install -m 0755 "$ZIPR_BIN" "${PKG_DIR}/usr/bin/zipr"
install -m 0755 "$ZIPR_GUI_BIN" "${PKG_DIR}/usr/bin/zipr-gui"
install -m 0644 "$ICON_SVG" "${PKG_DIR}/usr/share/icons/hicolor/scalable/apps/zipr.svg"

cat > "${PKG_DIR}/usr/share/applications/zipr.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=zipR
GenericName=Archive Manager
Comment=High-speed parallel archive manager and extractor
Exec=zipr-gui %F
Icon=zipr
Terminal=false
Categories=Utility;Archiving;Compression;
Keywords=archive;zip;7z;rar;tar;compress;extract;zipr;
StartupWMClass=zipr-gui
MimeType=application/x-zipr;application/zip;application/x-zip-compressed;application/x-7z-compressed;application/vnd.rar;application/x-rar;application/x-tar;application/x-compressed-tar;application/x-bzip-compressed-tar;application/x-bzip2-compressed-tar;application/x-xz-compressed-tar;application/x-zstd-compressed-tar;application/gzip;application/x-bzip2;application/x-xz;application/zstd;application/x-lz4;application/x-lzma;application/x-brotli;application/vnd.ms-cab-compressed;application/x-cd-image;application/x-apple-diskimage;application/x-ms-wim;application/x-xar;application/x-cpio;application/x-arj;application/x-lzh-compressed;application/x-lha;application/vnd.ms-htmlhelp;application/x-rpm;application/vnd.debian.binary-package;application/x-virtualbox-vdi;application/x-virtualbox-vmdk;application/x-virtualbox-vhd;application/x-qemu-disk;application/x-squashfs;application/x-compress;application/x-archive;
EOF
chmod 0644 "${PKG_DIR}/usr/share/applications/zipr.desktop"

cat > "${PKG_DIR}/usr/share/mime/packages/zipr.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-zipr">
    <comment>zipR archive</comment>
    <icon name="zipr"/>
    <magic priority="60">
      <match type="string" value="ZIPR" offset="0">
        <match type="little16" value="0x0001" offset="4"/>
        <match type="little16" value="0x0002" offset="4"/>
      </match>
    </magic>
    <glob pattern="*.zipr"/>
  </mime-type>
</mime-info>
EOF
chmod 0644 "${PKG_DIR}/usr/share/mime/packages/zipr.xml"

INSTALLED_SIZE="$(du -sk "${PKG_DIR}/usr" | awk '{print $1}')"

cat > "${PKG_DIR}/DEBIAN/control" <<EOF
Package: zipr
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: ARYAN007H <https://github.com/ARYAN007H/zipR>
Homepage: https://github.com/ARYAN007H/zipR
Depends: libc6, libgcc-s1, libfontconfig1, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcb1, libxcb-shape0, libxcb-xfixes0
Recommends: libwayland-client0, libvulkan1, libasound2t64 | libasound2, libssl3t64 | libssl3, shared-mime-info, desktop-file-utils, xdg-utils
Description: High-speed parallel archive manager and extractor
 zipR is a Rust + GPUI archive engine and desktop workbench with 59
 extractable formats (10 full read+write), clean-room RAR4/RAR5,
 zero-disk verification, and the chunk-indexed .zipr format.
EOF
chmod 0644 "${PKG_DIR}/DEBIAN/control"

cat > "${PKG_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
  if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/postinst"

cat > "${PKG_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
exit 0
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/prerm"

cat > "${PKG_DIR}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/postrm"

mkdir -p "$(dirname "$OUT_DEB")"
dpkg-deb --build --root-owner-group "$PKG_DIR" "$OUT_DEB"
echo "Built Debian package: ${OUT_DEB}"
