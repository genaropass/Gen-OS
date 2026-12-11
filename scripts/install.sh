#!/usr/bin/env bash
set -euo pipefail

REPO="genaropass/Gen-OS"
VERSION="${1:-v0.4.1}"
INSTALL_DIR="${GENOS_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64)  TARGET="x86_64-unknown-linux-gnu" ;;
  Darwin-arm64)  TARGET="aarch64-apple-darwin" ;;
  *)
    echo "Unsupported platform ${OS}-${ARCH}. Build from source with: cargo build --release"
    exit 1
    ;;
esac

URL="https://github.com/${REPO}/releases/download/${VERSION}/genos-${VERSION}-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading GenOS ${VERSION} (${TARGET})..."
curl -fsSL "$URL" -o "${TMP_DIR}/genos.tar.gz"
tar -xzf "${TMP_DIR}/genos.tar.gz" -C "$TMP_DIR"

mkdir -p "$INSTALL_DIR"
cp "${TMP_DIR}/genos-guard" "${INSTALL_DIR}/genos-guard"
cp "${TMP_DIR}/genos-sentinel" "${INSTALL_DIR}/genos-sentinel"
chmod +x "${INSTALL_DIR}/genos-guard" "${INSTALL_DIR}/genos-sentinel"

echo "Installed genos-guard and genos-sentinel to ${INSTALL_DIR}"
echo "Run: genos-sentinel redteam"
