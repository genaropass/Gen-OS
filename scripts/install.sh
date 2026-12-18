#!/usr/bin/env bash
set -euo pipefail

REPO="genaropass/Gen-OS"
VERSION="${1:-v0.5.1}"
INSTALL_DIR="${GENOS_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64)  TARGET="x86_64-unknown-linux-gnu" ;;
  *)
    echo "No prebuilt binary for ${OS}-${ARCH}. Build from source with: cargo build --release -p genos-guard -p genos-sentinel"
    exit 1
    ;;
esac

ARCHIVE="genos-${VERSION}-${TARGET}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${ARCHIVE}"
SHA_URL="${URL}.sha256"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading GenOS ${VERSION} (${TARGET})..."
curl -fsSL "$URL" -o "${TMP_DIR}/${ARCHIVE}"

if curl -fsSL "$SHA_URL" -o "${TMP_DIR}/${ARCHIVE}.sha256" 2>/dev/null; then
  echo "Verifying SHA-256 checksum..."
  (cd "$TMP_DIR" && sha256sum -c "${ARCHIVE}.sha256")
else
  echo "WARNING: No .sha256 checksum file published for ${VERSION}; skipping digest verification."
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"

mkdir -p "$INSTALL_DIR"
cp "${TMP_DIR}/genos-guard" "${INSTALL_DIR}/genos-guard"
cp "${TMP_DIR}/genos-sentinel" "${INSTALL_DIR}/genos-sentinel"
chmod +x "${INSTALL_DIR}/genos-guard" "${INSTALL_DIR}/genos-sentinel"

echo "Installed genos-guard and genos-sentinel to ${INSTALL_DIR}"
echo "Run: genos-sentinel redteam"
