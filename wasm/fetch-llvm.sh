#!/usr/bin/env bash
# The C compiler of the kit's WebAssembly module: the official LLVM release that wasm/build.mjs pins,
# for macOS on Apple silicon, fetched from the LLVM project's GitHub releases and refused unless its
# SHA-256 is the one written here. Only what the build uses is unpacked (clang, llvm-ar and clang's
# own headers), into DEST/LLVM-<version>-macOS-ARM64.
#
#   wasm/fetch-llvm.sh [DEST]     DEST defaults to ~/Library/Caches/bmk-llvm, where wasm/build.mjs looks
#
# An archive already in DEST is checked, never trusted: a wrong one is refused and nothing is unpacked.
# Prints the bin folder to give wasm/build.mjs as LLVM_BIN.
set -euo pipefail

VERSION=23.1.2
NAME="LLVM-${VERSION}-macOS-ARM64"
SHA256=d7c26fc6177e42842e2d1ffaad31aec057c56a924392b1a23d830abe2c5d53b1
URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-${VERSION}/${NAME}.tar.xz"
DEST="${1:-${HOME}/Library/Caches/bmk-llvm}"
ARCHIVE="${DEST}/${NAME}.tar.xz"

mkdir -p "$DEST"
if [ -x "${DEST}/${NAME}/bin/clang" ]; then
  echo "${DEST}/${NAME}/bin"
  exit 0
fi
if [ ! -f "$ARCHIVE" ]; then
  echo "fetching ${URL}" >&2
  curl -sSfL --retry 3 -o "${ARCHIVE}.part" "$URL"
  mv "${ARCHIVE}.part" "$ARCHIVE"
fi
GOT=$(shasum -a 256 "$ARCHIVE" | cut -d' ' -f1)
if [ "$GOT" != "$SHA256" ]; then
  echo "refused: ${ARCHIVE} has SHA-256 ${GOT}, LLVM ${VERSION} has ${SHA256}; nothing unpacked" >&2
  exit 1
fi
STAGE=$(mktemp -d "${DEST}/.unpack-XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
tar -xJf "$ARCHIVE" -C "$STAGE" \
  "${NAME}/bin/clang" "${NAME}/bin/clang-23" "${NAME}/bin/llvm-ar" "${NAME}/lib/clang"
mv "${STAGE}/${NAME}" "${DEST}/${NAME}"
echo "${DEST}/${NAME}/bin"
