#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 5 ]]; then
  echo "Usage: $0 <version> <zipr_bin> <zipr_gui_bin> <out_dmg> <out_zip>" >&2
  exit 1
fi

RAW_VERSION="$1"
ZIPR_BIN="$2"
ZIPR_GUI_BIN="$3"
OUT_DMG="$4"
OUT_ZIP="$5"

CLEAN_VERSION="${RAW_VERSION#v}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PLIST_TEMPLATE="${SCRIPT_DIR}/Info.plist.template"
ICON_SCRIPT="${REPO_ROOT}/packaging/generate_icons.py"

if [[ ! -f "$ZIPR_BIN" ]]; then
  echo "Error: zipr binary not found: ${ZIPR_BIN}" >&2
  exit 1
fi
if [[ ! -f "$ZIPR_GUI_BIN" ]]; then
  echo "Error: zipr-gui binary not found: ${ZIPR_GUI_BIN}" >&2
  exit 1
fi
if [[ ! -f "$PLIST_TEMPLATE" ]]; then
  echo "Error: Info.plist template not found: ${PLIST_TEMPLATE}" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_DMG")" "$(dirname "$OUT_ZIP")"
ABS_OUT_DMG="$(cd "$(dirname "$OUT_DMG")" && pwd)/$(basename "$OUT_DMG")"
ABS_OUT_ZIP="$(cd "$(dirname "$OUT_ZIP")" && pwd)/$(basename "$OUT_ZIP")"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

ICON_DIR="${WORK_DIR}/icons"
APP_DIR="${WORK_DIR}/zipR.app"
DMG_STAGE="${WORK_DIR}/dmg-stage"
ZIP_STAGE="${WORK_DIR}/zip-stage"

mkdir -p \
  "${APP_DIR}/Contents/MacOS" \
  "${APP_DIR}/Contents/Resources" \
  "$DMG_STAGE" \
  "$ZIP_STAGE"

python3 "$ICON_SCRIPT" --out-dir "$ICON_DIR"
iconutil -c icns "${ICON_DIR}/zipr.iconset" -o "${APP_DIR}/Contents/Resources/zipr.icns"

install -m 0755 "$ZIPR_GUI_BIN" "${APP_DIR}/Contents/MacOS/zipr-gui"
install -m 0755 "$ZIPR_BIN" "${APP_DIR}/Contents/MacOS/zipr"
printf 'APPL????' > "${APP_DIR}/Contents/PkgInfo"

python3 - "$PLIST_TEMPLATE" "${APP_DIR}/Contents/Info.plist" "$CLEAN_VERSION" <<'PY'
import sys
from pathlib import Path

src, dst, version = sys.argv[1], sys.argv[2], sys.argv[3]
content = Path(src).read_text(encoding="utf-8").replace("__VERSION__", version)
Path(dst).write_text(content, encoding="utf-8")
PY
chmod 0644 "${APP_DIR}/Contents/Info.plist"

codesign --force --deep --sign - "$APP_DIR"

cp -R "$APP_DIR" "${DMG_STAGE}/zipR.app"
ln -s /Applications "${DMG_STAGE}/Applications"

hdiutil create \
  -volname "zipR ${CLEAN_VERSION}" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$ABS_OUT_DMG"

install -m 0755 "$ZIPR_BIN" "${ZIP_STAGE}/zipr"
install -m 0755 "$ZIPR_GUI_BIN" "${ZIP_STAGE}/zipr-gui"
rm -f "$ABS_OUT_ZIP"
(cd "$ZIP_STAGE" && zip -q -9 "$ABS_OUT_ZIP" zipr zipr-gui)

echo "Built macOS DMG: ${ABS_OUT_DMG}"
echo "Built macOS ZIP: ${ABS_OUT_ZIP}"
