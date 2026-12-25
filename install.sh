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
    ASSET="zipr-x86_64-unknown-linux-gnu.zip"
    ;;
  Darwin:arm64 | Darwin:aarch64)
    ASSET="zipr-aarch64-apple-darwin.zip"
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
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

echo "Downloading ${ASSET} from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMPDIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

EXPECTED_HASH="$(awk -v asset="$ASSET" '
  {
    name = $2
    sub(/^\*/, "", name)
    sub(/^\.\//, "", name)
    if (name == asset) { print $1; exit }
  }
' "${TMPDIR}/SHA256SUMS.txt")"

if [ -z "$EXPECTED_HASH" ]; then
  echo "Error: no SHA-256 entry for ${ASSET} found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "${TMPDIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH="$(shasum -a 256 "${TMPDIR}/${ASSET}" | awk '{print $1}')"
else
  echo "Error: sha256sum or shasum is required to verify download integrity." >&2
  exit 1
fi

if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  echo "Error: SHA-256 verification failed for ${ASSET}" >&2
  echo "  expected: ${EXPECTED_HASH}" >&2
  echo "  actual:   ${ACTUAL_HASH}" >&2
  exit 1
fi
echo "SHA-256 verified (${ACTUAL_HASH})."

UNPACK_DIR="${TMPDIR}/unpacked"
mkdir -p "$UNPACK_DIR"

if command -v unzip >/dev/null 2>&1; then
  unzip -oq "${TMPDIR}/${ASSET}" -d "$UNPACK_DIR"
elif command -v python3 >/dev/null 2>&1; then
  python3 -m zipfile -e "${TMPDIR}/${ASSET}" "$UNPACK_DIR"
else
  echo "Error: unzip or python3 is required to unpack ${ASSET}." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"

ZIPR_BIN="$(find "$UNPACK_DIR" -type f -name zipr | head -n 1)"
if [ -z "$ZIPR_BIN" ]; then
  echo "Error: zipr binary not found inside ${ASSET}" >&2
  exit 1
fi

cp "$ZIPR_BIN" "${INSTALL_DIR}/zipr"
chmod 755 "${INSTALL_DIR}/zipr"

GUI_BIN="$(find "$UNPACK_DIR" -type f -name zipr-gui | head -n 1 || true)"
if [ -n "$GUI_BIN" ]; then
  cp "$GUI_BIN" "${INSTALL_DIR}/zipr-gui"
  chmod 755 "${INSTALL_DIR}/zipr-gui"
fi

echo "Installed zipR to ${INSTALL_DIR}/zipr"
if [ -n "$GUI_BIN" ]; then
  echo "Installed zipR GUI to ${INSTALL_DIR}/zipr-gui"
fi
"${INSTALL_DIR}/zipr" --version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH to run 'zipr' from anywhere:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
