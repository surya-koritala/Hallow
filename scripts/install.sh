#!/usr/bin/env sh
set -eu

# Hallow prebuilt binary installer with SHA-256 verification.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/surya-koritala/Hallow/main/scripts/install.sh | sh
#   VERSION=v0.11.0 INSTALL_DIR="$HOME/.local/bin" sh scripts/install.sh

REPO="surya-koritala/Hallow"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${VERSION:-latest}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "${OS}" in
  linux) OS="linux" ;;
  darwin) OS="darwin" ;;
  *)
    echo "Unsupported OS: ${OS}" >&2
    exit 1
    ;;
esac

case "${ARCH}" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

ASSET="hallow-${OS}-${ARCH}.tar.gz"
if [ "${OS}" = "darwin" ] && [ "${ARCH}" = "amd64" ]; then
  echo "Prebuilt macOS x86_64 binaries are not published; build from source with: cargo install --git https://github.com/${REPO}" >&2
  exit 1
fi

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading ${ASSET} from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/${ASSET}.sha256" -o "${TMP_DIR}/${ASSET}.sha256"

echo "Verifying SHA-256 checksum..."
(
  cd "${TMP_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${ASSET}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "${ASSET}.sha256"
  else
    echo "Neither sha256sum nor shasum found; cannot verify checksum" >&2
    exit 1
  fi
)

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"

if [ ! -d "${INSTALL_DIR}" ]; then
  mkdir -p "${INSTALL_DIR}" 2>/dev/null || sudo mkdir -p "${INSTALL_DIR}"
fi

if [ -w "${INSTALL_DIR}" ]; then
  install -m 0755 "${TMP_DIR}/hallow" "${INSTALL_DIR}/hallow"
else
  sudo install -m 0755 "${TMP_DIR}/hallow" "${INSTALL_DIR}/hallow"
fi

if ! "${INSTALL_DIR}/hallow" --version; then
  echo "${INSTALL_DIR}/hallow cannot start on this system. On Linux it needs glibc 2.28 or later." >&2
  exit 1
fi
echo "Installed Hallow to ${INSTALL_DIR}/hallow"
