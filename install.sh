#!/usr/bin/env sh
set -eu

REPO="ARYAN007H/zipR"
INSTALL_DIR="${ZIPR_INSTALL_DIR:-$HOME/.local/bin}"

if [ -n "${ZIPR_VERSION:-}" ]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${ZIPR_VERSION}"
else
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64 | Linux:amd64)
    PLATFORM="linux"
    ZIP_ASSET="zipr-x86_64-unknown-linux-gnu.zip"
    ;;
  Darwin:arm64 | Darwin:aarch64)
    PLATFORM="macos"
    ZIP_ASSET="zipr-aarch64-apple-darwin.zip"
    ;;
  *)
    echo "Unsupported prebuilt target: ${OS} ${ARCH}" >&2
    echo "Install from source instead:" >&2
    echo "  cargo install --git https://github.com/${REPO}.git zipr-cli" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "Error: curl is required to download zipR." >&2
  exit 1
fi

TMPDIR="$(mktemp -d)"
MOUNT_DIR=""
MOUNTED=0

cleanup() {
  if [ "$MOUNTED" -eq 1 ] && [ -n "$MOUNT_DIR" ]; then
    hdiutil detach "$MOUNT_DIR" -quiet >/dev/null 2>&1 || hdiutil detach "$MOUNT_DIR" -force -quiet >/dev/null 2>&1 || true
  fi
  rm -rf "$TMPDIR"
}
trap cleanup EXIT INT TERM

lookup_hash() {
  target_name="$1"
  awk -v asset="$target_name" '
    {
      name = $2
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      if (name == asset) { print $1; exit }
    }
  ' "${TMPDIR}/SHA256SUMS.txt"
}

verify_sha256() {
  file_path="$1"
  asset_name="$2"
  expected_hash="$(lookup_hash "$asset_name")"

  if [ -z "$expected_hash" ]; then
    echo "Error: no SHA-256 entry for ${asset_name} found in SHA256SUMS.txt" >&2
    exit 1
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    actual_hash="$(sha256sum "$file_path" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual_hash="$(shasum -a 256 "$file_path" | awk '{print $1}')"
  else
    echo "Error: sha256sum or shasum is required to verify download integrity." >&2
    exit 1
  fi

  if [ "$actual_hash" != "$expected_hash" ]; then
    echo "Error: SHA-256 verification failed for ${asset_name}" >&2
    echo "  expected: ${expected_hash}" >&2
    echo "  actual:   ${actual_hash}" >&2
    exit 1
  fi
  echo "SHA-256 verified (${actual_hash})."
}

install_from_zip() {
  asset_name="$1"
  zip_path="${TMPDIR}/${asset_name}"
  echo "Downloading ${asset_name} from ${BASE_URL}..."
  curl -fsSL "${BASE_URL}/${asset_name}" -o "$zip_path"
  verify_sha256 "$zip_path" "$asset_name"

  unpack_dir="${TMPDIR}/unpacked"
  mkdir -p "$unpack_dir"

  if command -v unzip >/dev/null 2>&1; then
    unzip -oq "$zip_path" -d "$unpack_dir"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -m zipfile -e "$zip_path" "$unpack_dir"
  else
    echo "Error: unzip or python3 is required to unpack ${asset_name}." >&2
    exit 1
  fi

  mkdir -p "$INSTALL_DIR"

  zipr_bin="$(find "$unpack_dir" -type f -name zipr | head -n 1)"
  if [ -z "$zipr_bin" ]; then
    echo "Error: zipr binary not found inside ${asset_name}" >&2
    exit 1
  fi

  cp "$zipr_bin" "${INSTALL_DIR}/zipr"
  chmod 755 "${INSTALL_DIR}/zipr"

  gui_bin="$(find "$unpack_dir" -type f -name zipr-gui | head -n 1 || true)"
  if [ -n "$gui_bin" ]; then
    cp "$gui_bin" "${INSTALL_DIR}/zipr-gui"
    chmod 755 "${INSTALL_DIR}/zipr-gui"
  fi

  if [ "$PLATFORM" = "macos" ] && command -v xattr >/dev/null 2>&1; then
    xattr -cr "${INSTALL_DIR}/zipr" >/dev/null 2>&1 || true
    if [ -n "$gui_bin" ]; then
      xattr -cr "${INSTALL_DIR}/zipr-gui" >/dev/null 2>&1 || true
    fi
  fi

  echo "Installed zipR to ${INSTALL_DIR}/zipr"
  if [ -n "$gui_bin" ]; then
    echo "Installed zipR GUI to ${INSTALL_DIR}/zipr-gui"
  fi
}

echo "Fetching SHA256SUMS.txt from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

INSTALLED_DMG=0
if [ "$PLATFORM" = "macos" ] && command -v hdiutil >/dev/null 2>&1; then
  DMG_ASSET=""
  if [ -n "${ZIPR_VERSION:-}" ]; then
    CLEAN_VER="${ZIPR_VERSION#v}"
    CANDIDATE="zipR-${CLEAN_VER}-arm64.dmg"
    if [ -n "$(lookup_hash "$CANDIDATE")" ]; then
      DMG_ASSET="$CANDIDATE"
    fi
  fi
  if [ -z "$DMG_ASSET" ]; then
    DMG_ASSET="$(awk '
      {
        name = $2
        sub(/^\*/, "", name)
        sub(/^\.\//, "", name)
        if (name ~ /^zipR-.*-arm64\.dmg$/) { print name; exit }
      }
    ' "${TMPDIR}/SHA256SUMS.txt")"
  fi

  if [ -n "$DMG_ASSET" ]; then
    DMG_PATH="${TMPDIR}/${DMG_ASSET}"
    echo "Downloading ${DMG_ASSET} from ${BASE_URL}..."
    curl -fsSL "${BASE_URL}/${DMG_ASSET}" -o "$DMG_PATH"
    verify_sha256 "$DMG_PATH" "$DMG_ASSET"

    MOUNT_DIR="${TMPDIR}/dmg-mount"
    mkdir -p "$MOUNT_DIR"
    hdiutil attach -nobrowse -quiet -mountpoint "$MOUNT_DIR" "$DMG_PATH"
    MOUNTED=1

    if [ ! -d "${MOUNT_DIR}/zipR.app" ]; then
      echo "Error: zipR.app not found inside ${DMG_ASSET}" >&2
      exit 1
    fi

    if [ -d /Applications ] && [ -w /Applications ]; then
      APPS_DIR="/Applications"
    else
      APPS_DIR="${HOME}/Applications"
      mkdir -p "$APPS_DIR"
    fi

    APP_DEST="${APPS_DIR}/zipR.app"
    APP_STAGE="${APPS_DIR}/.zipR.app.new.$$"
    rm -rf "$APP_STAGE"
    cp -R "${MOUNT_DIR}/zipR.app" "$APP_STAGE"
    if command -v xattr >/dev/null 2>&1; then
      xattr -cr "$APP_STAGE" >/dev/null 2>&1 || true
    fi
    rm -rf "$APP_DEST"
    mv "$APP_STAGE" "$APP_DEST"

    hdiutil detach "$MOUNT_DIR" -quiet >/dev/null 2>&1 || hdiutil detach "$MOUNT_DIR" -force -quiet >/dev/null 2>&1 || true
    MOUNTED=0

    mkdir -p "$INSTALL_DIR"
    ln -sf "${APP_DEST}/Contents/MacOS/zipr" "${INSTALL_DIR}/zipr"
    INSTALLED_DMG=1
    echo "Installed zipR.app to ${APP_DEST}"
    echo "Linked zipR CLI to ${INSTALL_DIR}/zipr"
  fi
fi

if [ "$INSTALLED_DMG" -eq 0 ]; then
  install_from_zip "$ZIP_ASSET"
fi

"${INSTALL_DIR}/zipr" --version

if [ "${ZIPR_NO_SETUP:-0}" != "1" ]; then
  if ! "${INSTALL_DIR}/zipr" setup; then
    echo "Warning: 'zipr setup' did not complete. You can retry with: ${INSTALL_DIR}/zipr setup" >&2
  fi
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH to run 'zipr' from anywhere:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
