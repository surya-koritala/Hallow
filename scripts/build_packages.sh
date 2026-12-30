#!/usr/bin/env bash
# Makes the .deb and .rpm packages of a binary.
#   scripts/build_packages.sh VERSION BINARY FOLDER
set -euo pipefail
VERSION="$1" BIN_PATH="$2" OUT="$3"
export VERSION BIN_PATH

NFPM_VERSION="2.41.2"
case "$(uname -m)" in
  x86_64)
    ARCH="amd64" RPM_ARCH="x86_64" NFPM_ARCH="x86_64"
    NFPM_SHA="e763ba82cc844c0084b66a386ccaff801b3e655a5bb20d222c3329880ff2e958"
    ;;
  aarch64)
    ARCH="arm64" RPM_ARCH="aarch64" NFPM_ARCH="arm64"
    NFPM_SHA="985496acee0bc6d7fdb2a41f94208120a7cf025e37446286c4aaa0988a18f268"
    ;;
  *)
    echo "Unsupported Linux architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
TGZ="nfpm_${NFPM_VERSION}_Linux_${NFPM_ARCH}.tar.gz"
curl -fsSL "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/${TGZ}" -o "${TMP}/${TGZ}"
echo "${NFPM_SHA}  ${TMP}/${TGZ}" | sha256sum -c -
tar -xzf "${TMP}/${TGZ}" -C "${TMP}" nfpm

mkdir -p "${OUT}"
ARCH="${ARCH}" "${TMP}/nfpm" package --config deploy/nfpm.yaml --packager deb \
  --target "${OUT}/hallow_${VERSION}_${ARCH}.deb"
ARCH="${RPM_ARCH}" "${TMP}/nfpm" package --config deploy/nfpm.yaml --packager rpm \
  --target "${OUT}/hallow-${VERSION}.${RPM_ARCH}.rpm"
